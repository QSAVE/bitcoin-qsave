// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_QSAVE_STARK_TRANSCRIPT_H
#define BITCOIN_CONSENSUS_QSAVE_STARK_TRANSCRIPT_H

#include <crypto/sha256.h>
#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/poseidon.h>

#include <array>
#include <cstring>

namespace QSAVE::stark {

// ============================================================================
// Fiat-Shamir Channel: SHA256-based transcript for STARK prover/verifier
// ============================================================================

class FiatShamirChannel {
    CSHA256 m_hasher;
    uint32_t m_squeeze_counter{0};
    bool m_squeezed{false};
    unsigned char m_last_hash[CSHA256::OUTPUT_SIZE]{};

    void ReseedIfNeeded()
    {
        if (m_squeezed) {
            m_hasher.Reset();
            m_hasher.Write(m_last_hash, sizeof(m_last_hash));
            m_squeezed = false;
        }
    }

    void Squeeze32(unsigned char out[CSHA256::OUTPUT_SIZE])
    {
        unsigned char counter_bytes[4];
        counter_bytes[0] = static_cast<unsigned char>(m_squeeze_counter & 0xFF);
        counter_bytes[1] = static_cast<unsigned char>((m_squeeze_counter >> 8) & 0xFF);
        counter_bytes[2] = static_cast<unsigned char>((m_squeeze_counter >> 16) & 0xFF);
        counter_bytes[3] = static_cast<unsigned char>((m_squeeze_counter >> 24) & 0xFF);
        m_squeeze_counter++;

        CSHA256 copy = m_hasher;
        copy.Write(counter_bytes, 4);
        copy.Finalize(out);

        std::memcpy(m_last_hash, out, CSHA256::OUTPUT_SIZE);
        m_hasher.Reset();
        m_hasher.Write(m_last_hash, sizeof(m_last_hash));
        m_squeezed = true;
    }

public:
    //! v0x07: domain-parameterized construction. Writes
    //! strlen(domain) bytes (no NUL terminator). Domain strings in use:
    //! "STARKv1" (v0x06 proofs), "STARKv2" (v0x07 proofs). A prover and its
    //! verifier must construct the channel with the same domain.
    explicit FiatShamirChannel(const char* domain)
    {
        m_hasher.Reset();
        m_hasher.Write(reinterpret_cast<const unsigned char*>(domain), std::strlen(domain));
    }

    //! Default channel: the v0x06 "STARKv1" domain. MUST stay byte-identical
    //! to the pre-v0x07 hard-coded body (it wrote the same 7 domain bytes), so
    //! every existing v0x06 transcript and proof vector is unchanged.
    FiatShamirChannel() : FiatShamirChannel("STARKv1") {}

    void Absorb(const unsigned char* data, size_t len)
    {
        ReseedIfNeeded();
        m_hasher.Write(data, len);
    }

    void AbsorbFp(Fp value)
    {
        unsigned char buf[8];
        value.Serialize(buf);
        Absorb(buf, 8);
    }

    void AbsorbDigest(const std::array<Fp, POSEIDON_CAPACITY>& digest)
    {
        for (const auto& elem : digest) {
            AbsorbFp(elem);
        }
    }

    Fp SqueezeField()
    {
        // QSAVE: reduce a 128-bit hash window mod p instead of 64
        // bits. A 64-bit value reduced mod p = 2^64-2^32+1 is biased toward small
        // field elements by ~2^-32 (the [MODULUS, 2^64) range folds back onto
        // [0, 2^32-2)); widening to 128 bits drops that Fiat-Shamir challenge bias
        // to ~2^-64. The reduction is the same correct Goldilocks 128-bit reduction
        // operator* uses (field.h ReduceFull64), shared verbatim by prover and
        // verifier so the derived challenge is identical on both sides.
        unsigned char hash[CSHA256::OUTPUT_SIZE];
        Squeeze32(hash);
        uint64_t lo = 0, hi = 0;
        for (int i = 7; i >= 0; i--) lo = (lo << 8) | hash[i];   // LE(hash[0..7])
        for (int i = 15; i >= 8; i--) hi = (hi << 8) | hash[i];  // LE(hash[8..15])
        return Fp::FromRaw(Fp::ReduceFull64(lo, hi));
    }

    uint64_t SqueezeIndex(uint64_t max)
    {
        if (max <= 1) return 0;
        unsigned char hash[CSHA256::OUTPUT_SIZE];
        Squeeze32(hash);
        uint64_t val = 0;
        for (int i = 7; i >= 0; i--) {
            val = (val << 8) | hash[i];
        }
        return val % max;
    }

    // ---- Fiat-Shamir grinding proof-of-work ----

    //! Number of leading zero bits of the 32-byte squeeze of THIS channel with the
    //! 8-byte little-endian `nonce` absorbed, computed on a COPY so this channel is
    //! NOT mutated. The prover searches for a nonce whose value is >= GRINDING_BITS;
    //! the verifier checks the same. Pure function of the channel state + nonce.
    uint32_t GrindingZeroBits(uint64_t nonce) const
    {
        FiatShamirChannel copy = *this;
        unsigned char buf[8];
        for (int i = 0; i < 8; ++i) buf[i] = static_cast<unsigned char>((nonce >> (8 * i)) & 0xFF);
        copy.Absorb(buf, 8);
        unsigned char hash[CSHA256::OUTPUT_SIZE];
        copy.Squeeze32(hash);
        uint32_t bits = 0;
        for (unsigned char b : hash) {
            if (b == 0) { bits += 8; continue; }
            for (int i = 7; i >= 0; --i) {
                if (b & (1u << i)) return bits;
                ++bits;
            }
        }
        return bits;
    }

    //! Absorb the (validated) grinding nonce into the live channel so every
    //! subsequent challenge/query depends on it. Prover and verifier call this with
    //! the SAME nonce after the grinding check passes.
    void AbsorbGrindingNonce(uint64_t nonce)
    {
        unsigned char buf[8];
        for (int i = 0; i < 8; ++i) buf[i] = static_cast<unsigned char>((nonce >> (8 * i)) & 0xFF);
        Absorb(buf, 8);
    }
};

} // namespace QSAVE::stark

#endif // BITCOIN_CONSENSUS_QSAVE_STARK_TRANSCRIPT_H
