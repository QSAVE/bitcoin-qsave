// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE QD4 seed<->authority binding — the SHARED C_seed REFERENCE. See cseed.h
// for the construction (DOMAIN_TAG_CSEED, the explicit seed_len lane, injective
// BE-32 packing, the PoseidonHash call and serialization) and the soundness
// argument. This is the exact native value the two in-circuit gadgets
// reproduce; it is ADDITIVE and touches no frozen AIR.

#include <test/util/qsave_cseed.h>

#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/poseidon.h>

#include <support/cleanse.h>

#include <array>
#include <cstdint>
#include <vector>

namespace QSAVE::seedproof {

using stark::Fp;

void ComputeCseed(std::span<const unsigned char> wallet_seed, unsigned char out32[32])
{
    const size_t len = wallet_seed.size();
    const size_t nlanes = (len + 3) / 4; // ceil(len/4); final lane may be partial

    // Input vector: [ DOMAIN_TAG_CSEED, Fp(seed_len), <injective BE-32 seed lanes> ].
    // The tag makes C_seed distinct from the C_k/Cx family; the explicit seed_len
    // lane defeats the same-lane-count zero-padding collision (see cseed.h).
    std::vector<Fp> input;
    input.reserve(2 + nlanes);
    input.push_back(DomainTagCseed());
    input.push_back(Fp(static_cast<uint64_t>(len)));
    for (size_t i = 0; i < nlanes; ++i) {
        // lane = S[4i]<<24 | S[4i+1]<<16 | S[4i+2]<<8 | S[4i+3]; indices past the
        // seed end contribute 0 (the final partial lane zero-pads the low bytes).
        // Each lane < 2^32 < p, so the byte->field map is injective by construction.
        uint32_t v = 0;
        for (int b = 0; b < 4; ++b) {
            const size_t idx = 4 * i + static_cast<size_t>(b);
            const unsigned char byte = (idx < len) ? wallet_seed[idx] : 0;
            v |= static_cast<uint32_t>(byte) << (24 - 8 * b);
        }
        input.push_back(Fp(static_cast<uint64_t>(v)));
    }

    // The existing sponge: rate 8 / capacity 4, length-domain-separated. Squeeze 4
    // capacity words, serialize LE (same serialization as AuthorityCommitment's Cx).
    const std::array<Fp, 4> out = stark::PoseidonHash(input.data(), input.size());
    for (int i = 0; i < 4; ++i) out[i].Serialize(out32 + i * 8);

    // The packed lanes carry seed material — cleanse the scratch before return.
    memory_cleanse(input.data(), input.size() * sizeof(Fp));
}

} // namespace QSAVE::seedproof
