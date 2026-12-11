// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: fuzz the canonical bundle/chunk/header serialization round-trips and the
// consensus hash helpers. The QSAVE wire structures use
// SERIALIZE_METHODS over Bitcoin Core's canonical serializer, so any value that
// decodes from arbitrary bytes MUST re-serialize byte-for-byte (canonical
// round-trip), and the hash helpers must never crash on adversarial inputs.

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/carrier.h> // QSAVE_SPEND_MAGIC_BYTES
#include <hash.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>

#include <cassert>
#include <cstdint>
#include <ios>
#include <vector>

using namespace QSAVE;

namespace {

//! Decode a T from `buffer`. If `buffer` decodes cleanly with no trailing bytes,
//! re-serialize and assert the encoding is byte-identical: SERIALIZE_METHODS over
//! the canonical serializer must round-trip. Truncation / malformed input throws
//! and is swallowed (an expected outcome for arbitrary fuzz bytes).
template <typename T>
void RoundTrip(const std::vector<uint8_t>& buffer)
{
    T obj{};
    try {
        SpanReader reader{buffer};
        reader >> obj;
        if (!reader.empty()) {
            // Trailing bytes: the input was not a canonical single-object
            // encoding. Re-encoding obj would not reproduce `buffer`, so only
            // assert the weaker invariant: re-encode then re-decode is stable.
            DataStream reser{};
            reser << obj;
            T obj2{};
            SpanReader r2{reser};
            r2 >> obj2;
            assert(r2.empty());
            DataStream reser2{};
            reser2 << obj2;
            assert(reser.size() == reser2.size());
            assert(std::equal(reser.begin(), reser.end(), reser2.begin()));
            return;
        }
    } catch (const std::ios_base::failure&) {
        return;
    }

    // Clean, fully-consumed decode: the re-encoding MUST equal the input bytes.
    DataStream reser{};
    reser << obj;
    assert(reser.size() == buffer.size());
    assert(std::equal(reser.begin(), reser.end(),
                      reinterpret_cast<const std::byte*>(buffer.data())));

    // And decoding the re-encoding yields an identical object encoding (idempotent).
    T obj2{};
    SpanReader r2{reser};
    r2 >> obj2;
    assert(r2.empty());
    DataStream reser2{};
    reser2 << obj2;
    assert(reser.size() == reser2.size());
    assert(std::equal(reser.begin(), reser.end(), reser2.begin()));
}

} // namespace

FUZZ_TARGET(qsave_bundle)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};

    // The structure to round-trip is chosen by the fuzzer so a single corpus
    // exercises every QSAVE wire type.
    const uint8_t selector = provider.ConsumeIntegral<uint8_t>();
    const std::vector<uint8_t> rest = provider.ConsumeRemainingBytes<uint8_t>();

    switch (selector % 6) {
    case 0:
        RoundTrip<QSAVEBundle>(rest);
        break;
    case 1:
        RoundTrip<qsave_spend_chunk>(rest);
        break;
    case 2:
        RoundTrip<qsave_carrier_header>(rest);
        break;
    case 3:
        RoundTrip<QSAVEClaim>(rest);
        break;
    case 4:
        RoundTrip<QSAVEBindingHeader>(rest);
        break;
    case 5:
        RoundTrip<QSAVEProofDescriptor>(rest);
        break;
    }

    // Exercise the consensus hash helpers on a decoded bundle (when it decodes).
    // The helpers must never crash and must be deterministic for a given input.
    QSAVEBundle bundle{};
    try {
        SpanReader reader{rest};
        reader >> bundle;
    } catch (const std::ios_base::failure&) {
        return;
    }

    const uint256 binding_a = BindingHeaderHash(bundle.binding_header);
    const uint256 binding_b = BindingHeaderHash(bundle.binding_header);
    assert(binding_a == binding_b);

    const uint256 transport_a = TransportHeaderHash(bundle.transport_header);
    assert(transport_a == TransportHeaderHash(bundle.transport_header));

    const uint256 claims_a = BindingClaimsRoot(bundle.claims);
    assert(claims_a == BindingClaimsRoot(bundle.claims));

    const uint256 desc_a = ProofDescriptorRoot(bundle.proof_descriptors);
    assert(desc_a == ProofDescriptorRoot(bundle.proof_descriptors));

    const uint256 meta_a = BundleMetadataHash(bundle.metadata);
    assert(meta_a == BundleMetadataHash(bundle.metadata));

    const uint256 logical_a = LogicalBundleId(bundle.version, bundle.proof_system_id,
                                              bundle.activation_id, binding_a, transport_a);
    assert(logical_a == LogicalBundleId(bundle.version, bundle.proof_system_id,
                                        bundle.activation_id, binding_a, transport_a));

    // ComputeSpendMagic must always return exactly QSAVE_SPEND_MAGIC_BYTES bytes.
    const std::vector<unsigned char> magic =
        ComputeSpendMagic(bundle.activation_id, bundle.activation_id, bundle.binding_header.metadata_hash);
    assert(magic.size() == QSAVE_SPEND_MAGIC_BYTES);
}
