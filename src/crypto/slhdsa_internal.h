// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: SLH-DSA internals shared between verification (slhdsa.cpp, consensus
// path) and key generation / signing (slhdsa_sign.cpp, wallet side). Not a
// public interface: include crypto/slhdsa.h or crypto/slhdsa_sign.h instead.
//
// Every function is named for, and follows line by line, the FIPS 205
// (August 2024) algorithm it implements. The one implementation device that is
// not in the pseudocode is the SHA-2 midstate: FIPS 205 section 11.2 pads
// PK.seed to a full compression block (64 bytes for SHA-256, 128 for SHA-512)
// precisely so that the state after that block can be computed once and reused.
// Reusing it changes no output.

#ifndef BITCOIN_CRYPTO_SLHDSA_INTERNAL_H
#define BITCOIN_CRYPTO_SLHDSA_INTERNAL_H

#include <crypto/sha256.h>
#include <crypto/sha512.h>
#include <crypto/slhdsa.h>

#include <cstddef>
#include <cstdint>
#include <span>

namespace slhdsa::internal {

//! ADRS types, FIPS 205 Table 1.
inline constexpr uint32_t WOTS_HASH = 0;
inline constexpr uint32_t WOTS_PK = 1;
inline constexpr uint32_t TREE = 2;
inline constexpr uint32_t FORS_TREE = 3;
inline constexpr uint32_t FORS_ROOTS = 4;
inline constexpr uint32_t WOTS_PRF = 5;
inline constexpr uint32_t FORS_PRF = 6;

//! lg_w = 4 for every FIPS 205 parameter set; w = 16.
inline constexpr uint32_t LG_W = 4;
inline constexpr uint32_t W = 16;
inline constexpr uint32_t WOTS_LEN2 = 3;

//! The 32-byte address of FIPS 205 section 4.2 (Figure 2 layout):
//!   layer(4) || tree(12) || type(4) || three 4-byte type-specific words.
//! Member functions are the standard's member functions (Table 1).
struct Adrs {
    unsigned char b[32]{};

    void SetLayerAddress(uint32_t l) { Put32(0, l); }
    //! Tree address: 12 bytes big-endian. Every parameter set has
    //! h - h' <= 64, so the top 4 bytes are always zero.
    void SetTreeAddress(uint64_t t)
    {
        Put32(4, 0);
        Put32(8, static_cast<uint32_t>(t >> 32));
        Put32(12, static_cast<uint32_t>(t));
    }
    void SetTypeAndClear(uint32_t y)
    {
        Put32(16, y);
        for (int i = 20; i < 32; ++i) b[i] = 0;
    }
    void SetKeyPairAddress(uint32_t i) { Put32(20, i); }
    uint32_t GetKeyPairAddress() const { return Get32(20); }
    void SetChainAddress(uint32_t i) { Put32(24, i); }
    void SetTreeHeight(uint32_t i) { Put32(24, i); }
    void SetHashAddress(uint32_t i) { Put32(28, i); }
    void SetTreeIndex(uint32_t i) { Put32(28, i); }
    uint32_t GetTreeIndex() const { return Get32(28); }

    //! Compressed address ADRSc of FIPS 205 section 11.2 (22 bytes):
    //!   ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32].
    void Compress(unsigned char out[22]) const
    {
        out[0] = b[3];
        for (int i = 0; i < 8; ++i) out[1 + i] = b[8 + i];
        out[9] = b[19];
        for (int i = 0; i < 12; ++i) out[10 + i] = b[20 + i];
    }

private:
    void Put32(int off, uint32_t v)
    {
        b[off] = static_cast<unsigned char>(v >> 24);
        b[off + 1] = static_cast<unsigned char>(v >> 16);
        b[off + 2] = static_cast<unsigned char>(v >> 8);
        b[off + 3] = static_cast<unsigned char>(v);
    }
    uint32_t Get32(int off) const
    {
        return (static_cast<uint32_t>(b[off]) << 24) | (static_cast<uint32_t>(b[off + 1]) << 16) |
               (static_cast<uint32_t>(b[off + 2]) << 8) | static_cast<uint32_t>(b[off + 3]);
    }
};

//! Hashing context for one public key: the parameters, PK.seed, and the SHA-2
//! midstates after the padded PK.seed block. Implements the functions of FIPS
//! 205 section 11.2.1 (n = 16) and 11.2.2 (n = 24, 32).
class Ctx
{
public:
    //! `pk_seed` must be exactly p.n bytes (caller-checked). `secret` is set by
    //! the signing side only: every hash call then wipes its own temporaries
    //! (hasher state and untruncated digest), because they are derived from
    //! SK.seed or from WOTS+/FORS secret values.
    Ctx(const Params& p, const unsigned char* pk_seed, VerifyStats* stats, bool secret = false);

    const Params& P() const { return m_p; }
    const unsigned char* PkSeed() const { return m_pk_seed; }

    //! F(PK.seed, ADRS, M1): |M1| = n. out is n bytes; out may alias m1.
    void F(const Adrs& adrs, const unsigned char* m1, unsigned char* out) const;
    //! H(PK.seed, ADRS, M2): |M2| = 2n, given as two n-byte halves.
    void H(const Adrs& adrs, const unsigned char* left, const unsigned char* right, unsigned char* out) const;
    //! T_l(PK.seed, ADRS, M_l): |M_l| = len bytes (a multiple of n).
    void T(const Adrs& adrs, const unsigned char* ml, size_t len, unsigned char* out) const;
    //! PRF(PK.seed, SK.seed, ADRS). Signing side only; sk_seed is secret.
    void PRF(const Adrs& adrs, const unsigned char* sk_seed, unsigned char* out) const;
    //! H_msg(R, PK.seed, PK.root, M): writes p.m bytes to out.
    void HMsg(const unsigned char* r, const unsigned char* pk_root,
              std::span<const unsigned char> msg, unsigned char* out) const;

private:
    const Params& m_p;
    unsigned char m_pk_seed[MAX_N];
    CSHA256 m_mid256;  //!< SHA-256 state after PK.seed || toByte(0, 64 - n)
    CSHA512 m_mid512;  //!< SHA-512 state after PK.seed || toByte(0, 128 - n); unused when n = 16
    VerifyStats* m_stats;
    bool m_secret;

    void Hash256(const Adrs& adrs, const unsigned char* a, size_t alen,
                 const unsigned char* b, size_t blen, unsigned char* out) const;
    void Hash512(const Adrs& adrs, const unsigned char* a, size_t alen,
                 const unsigned char* b, size_t blen, unsigned char* out) const;
};

//! FIPS 205 Algorithm 4, base_2b(X, b, out_len). Reads ceil(out_len*b/8) bytes of X.
void Base2b(const unsigned char* x, uint32_t b, uint32_t out_len, uint32_t* out);

//! The len base-w digits (message digits then checksum digits) used by
//! Algorithms 7 and 8 (their lines 1-7 / 1-9 are identical). `msg` is n bytes.
void WotsDigits(const Params& p, const unsigned char* msg, uint32_t* digits);

//! Message digest split of Algorithms 19 and 20: from the m-byte digest,
//! md (first ceil(k*a/8) bytes, returned as a pointer into digest), idx_tree
//! and idx_leaf.
void SplitDigest(const Params& p, const unsigned char* digest, uint64_t& idx_tree, uint32_t& idx_leaf);

//! Algorithm 5, chain(X, i, s, PK.seed, ADRS). out may alias x.
void Chain(const Ctx& c, const unsigned char* x, uint32_t i, uint32_t s, Adrs& adrs, unsigned char* out);

//! Algorithm 8, wots_pkFromSig. sig is len*n bytes, msg n bytes, out n bytes.
void WotsPkFromSig(const Ctx& c, const unsigned char* sig, const unsigned char* msg, Adrs& adrs, unsigned char* out);

//! Algorithm 11, xmss_pkFromSig. sig_xmss is (len + h')*n bytes.
void XmssPkFromSig(const Ctx& c, uint32_t idx, const unsigned char* sig_xmss, const unsigned char* msg,
                   Adrs& adrs, unsigned char* out);

//! Algorithm 17, fors_pkFromSig. sig_fors is k*(1+a)*n bytes; md is ceil(k*a/8) bytes.
void ForsPkFromSig(const Ctx& c, const unsigned char* sig_fors, const unsigned char* md, Adrs& adrs, unsigned char* out);

} // namespace slhdsa::internal

#endif // BITCOIN_CRYPTO_SLHDSA_INTERNAL_H
