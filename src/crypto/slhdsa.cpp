// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: SLH-DSA verification, FIPS 205 (August 2024), SHA-2 parameter sets.
// See crypto/slhdsa.h. Algorithm numbers in comments are FIPS 205's.

#include <crypto/slhdsa.h>
#include <crypto/slhdsa_internal.h>
#include <support/cleanse.h>

#include <cstring>
#include <vector>

namespace slhdsa {

namespace {

// FIPS 205 Table 2 (SHA2 rows). len = 2n + 3 (lg_w = 4, section 5 eq. 5.1-5.4).
// Signature size = (1 + k(1 + a) + h + d*len) * n (Figure 17); the constants
// below are cross-checked against that formula by a static_assert each.
constexpr size_t SigBytes(uint32_t n, uint32_t h, uint32_t d, uint32_t a, uint32_t k)
{
    return static_cast<size_t>(1 + k * (1 + a) + h + d * (2 * n + 3)) * n;
}
static_assert(SigBytes(16, 63, 7, 12, 14) == 7856);
static_assert(SigBytes(16, 66, 22, 6, 33) == 17088);
static_assert(SigBytes(24, 63, 7, 14, 17) == 16224);
static_assert(SigBytes(24, 66, 22, 8, 33) == 35664);
static_assert(SigBytes(32, 64, 8, 14, 22) == 29792);
static_assert(SigBytes(32, 68, 17, 9, 35) == 49856);

constexpr Params MakeParams(ParamSet id, const char* name, uint32_t n, uint32_t h, uint32_t d, uint32_t hp,
                            uint32_t a, uint32_t k, uint32_t m)
{
    return Params{id, name, n, h, d, hp, a, k, m, 2 * n + 3, 2 * static_cast<size_t>(n),
                  4 * static_cast<size_t>(n), SigBytes(n, h, d, a, k)};
}

constexpr Params PARAMS[] = {
    //          id                   name                  n   h   d  h'  a   k   m
    MakeParams(ParamSet::SHA2_128S, "SLH-DSA-SHA2-128s", 16, 63, 7, 9, 12, 14, 30),
    MakeParams(ParamSet::SHA2_128F, "SLH-DSA-SHA2-128f", 16, 66, 22, 3, 6, 33, 34),
    MakeParams(ParamSet::SHA2_192S, "SLH-DSA-SHA2-192s", 24, 63, 7, 9, 14, 17, 39),
    MakeParams(ParamSet::SHA2_192F, "SLH-DSA-SHA2-192f", 24, 66, 22, 3, 8, 33, 42),
    MakeParams(ParamSet::SHA2_256S, "SLH-DSA-SHA2-256s", 32, 64, 8, 8, 14, 22, 47),
    MakeParams(ParamSet::SHA2_256F, "SLH-DSA-SHA2-256f", 32, 68, 17, 4, 9, 35, 49),
};

// m = ceil(k*a/8) + ceil((h - h')/8) + ceil(h'/8) (section 9.2), h = h' * d.
constexpr bool ParamsConsistent()
{
    for (const Params& p : PARAMS) {
        if (p.h != p.hp * p.d) return false;
        if (p.m != (p.k * p.a + 7) / 8 + (p.h - p.hp + 7) / 8 + (p.hp + 7) / 8) return false;
        if (p.n > MAX_N || p.wots_len > MAX_WOTS_LEN || p.k > MAX_FORS_K || p.m > MAX_M) return false;
        if (p.h - p.hp > 64 || p.hp > 31) return false;
        if (p.a > 31) return false;
    }
    return true;
}
static_assert(ParamsConsistent());

inline uint64_t Sha256Blocks(size_t len) { return (len + 9 + 63) / 64; }
inline uint64_t Sha512Blocks(size_t len) { return (len + 17 + 127) / 128; }

} // namespace

const Params* GetParams(ParamSet ps)
{
    for (const Params& p : PARAMS) {
        if (p.id == ps) return &p;
    }
    return nullptr;
}

const Params* GetParams(uint8_t ps_byte)
{
    return GetParams(static_cast<ParamSet>(ps_byte));
}

namespace internal {

Ctx::Ctx(const Params& p, const unsigned char* pk_seed, VerifyStats* stats, bool secret) : m_p{p}, m_stats{stats}, m_secret{secret}
{
    static const unsigned char ZEROS[128] = {};
    std::memset(m_pk_seed, 0, sizeof(m_pk_seed));
    std::memcpy(m_pk_seed, pk_seed, p.n);
    // PK.seed || toByte(0, 64 - n): exactly one SHA-256 block.
    m_mid256.Write(m_pk_seed, p.n).Write(ZEROS, 64 - p.n);
    if (m_stats) m_stats->sha256_blocks += 1;
    if (p.n != 16) {
        // PK.seed || toByte(0, 128 - n): exactly one SHA-512 block.
        m_mid512.Write(m_pk_seed, p.n).Write(ZEROS, 128 - p.n);
        if (m_stats) m_stats->sha512_blocks += 1;
    }
}

void Ctx::Hash256(const Adrs& adrs, const unsigned char* a, size_t alen,
                  const unsigned char* b, size_t blen, unsigned char* out) const
{
    unsigned char adrsc[22];
    adrs.Compress(adrsc);
    unsigned char full[CSHA256::OUTPUT_SIZE];
    CSHA256 h{m_mid256};
    h.Write(adrsc, sizeof(adrsc)).Write(a, alen);
    if (blen) h.Write(b, blen);
    h.Finalize(full);
    std::memcpy(out, full, m_p.n); // Trunc_n
    if (m_secret) {
        memory_cleanse(full, sizeof(full));
        memory_cleanse(&h, sizeof(h));
    }
    if (m_stats) m_stats->sha256_blocks += Sha256Blocks(sizeof(adrsc) + alen + blen);
}

void Ctx::Hash512(const Adrs& adrs, const unsigned char* a, size_t alen,
                  const unsigned char* b, size_t blen, unsigned char* out) const
{
    unsigned char adrsc[22];
    adrs.Compress(adrsc);
    unsigned char full[CSHA512::OUTPUT_SIZE];
    CSHA512 h{m_mid512};
    h.Write(adrsc, sizeof(adrsc)).Write(a, alen);
    if (blen) h.Write(b, blen);
    h.Finalize(full);
    std::memcpy(out, full, m_p.n); // Trunc_n
    if (m_secret) {
        memory_cleanse(full, sizeof(full));
        memory_cleanse(&h, sizeof(h));
    }
    if (m_stats) m_stats->sha512_blocks += Sha512Blocks(sizeof(adrsc) + alen + blen);
}

// F is SHA-256 for every SHA-2 parameter set (sections 11.2.1 and 11.2.2).
void Ctx::F(const Adrs& adrs, const unsigned char* m1, unsigned char* out) const
{
    Hash256(adrs, m1, m_p.n, nullptr, 0, out);
    if (m_stats) m_stats->f_calls += 1;
}

// H is SHA-256 for n = 16 and SHA-512 for n = 24, 32.
void Ctx::H(const Adrs& adrs, const unsigned char* left, const unsigned char* right, unsigned char* out) const
{
    if (m_p.n == 16) {
        Hash256(adrs, left, m_p.n, right, m_p.n, out);
    } else {
        Hash512(adrs, left, m_p.n, right, m_p.n, out);
    }
    if (m_stats) m_stats->h_calls += 1;
}

// T_l is SHA-256 for n = 16 and SHA-512 for n = 24, 32.
void Ctx::T(const Adrs& adrs, const unsigned char* ml, size_t len, unsigned char* out) const
{
    if (m_p.n == 16) {
        Hash256(adrs, ml, len, nullptr, 0, out);
    } else {
        Hash512(adrs, ml, len, nullptr, 0, out);
    }
    if (m_stats) m_stats->t_calls += 1;
}

// PRF is SHA-256 for every SHA-2 parameter set.
void Ctx::PRF(const Adrs& adrs, const unsigned char* sk_seed, unsigned char* out) const
{
    Hash256(adrs, sk_seed, m_p.n, nullptr, 0, out);
}

// H_msg (sections 11.2.1, 11.2.2):
//   n = 16:      MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m)
//   n = 24, 32:  MGF1-SHA-512(R || PK.seed || SHA-512(R || PK.seed || PK.root || M), m)
// MGF1 is that of NIST SP 800-56B rev. 2 section 7.2.2.2: the concatenation of
// Hash(seed || I2OSP(counter, 4)) for counter = 0, 1, ..., truncated to m bytes.
void Ctx::HMsg(const unsigned char* r, const unsigned char* pk_root,
               std::span<const unsigned char> msg, unsigned char* out) const
{
    const uint32_t n = m_p.n;
    const uint32_t m = m_p.m;
    if (n == 16) {
        unsigned char inner[CSHA256::OUTPUT_SIZE];
        CSHA256().Write(r, n).Write(m_pk_seed, n).Write(pk_root, n).Write(msg.data(), msg.size()).Finalize(inner);
        if (m_stats) m_stats->sha256_blocks += Sha256Blocks(3 * static_cast<size_t>(n) + msg.size());
        uint32_t done = 0;
        for (uint32_t counter = 0; done < m; ++counter) {
            const unsigned char cbe[4] = {static_cast<unsigned char>(counter >> 24), static_cast<unsigned char>(counter >> 16),
                                          static_cast<unsigned char>(counter >> 8), static_cast<unsigned char>(counter)};
            unsigned char block[CSHA256::OUTPUT_SIZE];
            CSHA256().Write(r, n).Write(m_pk_seed, n).Write(inner, sizeof(inner)).Write(cbe, 4).Finalize(block);
            if (m_stats) m_stats->sha256_blocks += Sha256Blocks(2 * static_cast<size_t>(n) + sizeof(inner) + 4);
            const uint32_t take = (m - done < sizeof(block)) ? (m - done) : static_cast<uint32_t>(sizeof(block));
            std::memcpy(out + done, block, take);
            done += take;
        }
    } else {
        unsigned char inner[CSHA512::OUTPUT_SIZE];
        CSHA512().Write(r, n).Write(m_pk_seed, n).Write(pk_root, n).Write(msg.data(), msg.size()).Finalize(inner);
        if (m_stats) m_stats->sha512_blocks += Sha512Blocks(3 * static_cast<size_t>(n) + msg.size());
        uint32_t done = 0;
        for (uint32_t counter = 0; done < m; ++counter) {
            const unsigned char cbe[4] = {static_cast<unsigned char>(counter >> 24), static_cast<unsigned char>(counter >> 16),
                                          static_cast<unsigned char>(counter >> 8), static_cast<unsigned char>(counter)};
            unsigned char block[CSHA512::OUTPUT_SIZE];
            CSHA512().Write(r, n).Write(m_pk_seed, n).Write(inner, sizeof(inner)).Write(cbe, 4).Finalize(block);
            if (m_stats) m_stats->sha512_blocks += Sha512Blocks(2 * static_cast<size_t>(n) + sizeof(inner) + 4);
            const uint32_t take = (m - done < sizeof(block)) ? (m - done) : static_cast<uint32_t>(sizeof(block));
            std::memcpy(out + done, block, take);
            done += take;
        }
    }
    if (m_stats) m_stats->hmsg_calls += 1;
}

// Algorithm 4: base_2b(X, b, out_len).
void Base2b(const unsigned char* x, uint32_t b, uint32_t out_len, uint32_t* out)
{
    uint32_t in = 0;
    uint32_t bits = 0;
    uint64_t total = 0;
    const uint64_t mask = (uint64_t{1} << b) - 1;
    for (uint32_t o = 0; o < out_len; ++o) {
        while (bits < b) {
            total = (total << 8) + x[in];
            ++in;
            bits += 8;
        }
        bits -= b;
        out[o] = static_cast<uint32_t>((total >> bits) & mask);
    }
}

// Algorithm 7 lines 1-7 == Algorithm 8 lines 1-7.
void WotsDigits(const Params& p, const unsigned char* msg, uint32_t* digits)
{
    const uint32_t len1 = 2 * p.n;
    uint32_t csum = 0;
    Base2b(msg, LG_W, len1, digits);
    for (uint32_t i = 0; i < len1; ++i) csum += W - 1 - digits[i];
    // csum <- csum << ((8 - ((len2 * lg_w) mod 8)) mod 8); len2*lg_w = 12, so << 4.
    csum <<= (8 - ((WOTS_LEN2 * LG_W) % 8)) % 8;
    // toByte(csum, ceil(len2 * lg_w / 8)) = 2 bytes, big-endian.
    const unsigned char cb[2] = {static_cast<unsigned char>(csum >> 8), static_cast<unsigned char>(csum)};
    Base2b(cb, LG_W, WOTS_LEN2, digits + len1);
}

// Algorithm 19 lines 6-10 == Algorithm 20 lines 7-11.
void SplitDigest(const Params& p, const unsigned char* digest, uint64_t& idx_tree, uint32_t& idx_leaf)
{
    const uint32_t md_bytes = (p.k * p.a + 7) / 8;
    const uint32_t tree_bits = p.h - p.hp;
    const uint32_t tree_bytes = (tree_bits + 7) / 8;
    const uint32_t leaf_bytes = (p.hp + 7) / 8;
    uint64_t t = 0;
    for (uint32_t i = 0; i < tree_bytes; ++i) t = (t << 8) | digest[md_bytes + i];
    if (tree_bits < 64) t &= (uint64_t{1} << tree_bits) - 1;
    uint32_t l = 0;
    for (uint32_t i = 0; i < leaf_bytes; ++i) l = (l << 8) | digest[md_bytes + tree_bytes + i];
    l &= (uint32_t{1} << p.hp) - 1;
    idx_tree = t;
    idx_leaf = l;
}

// Algorithm 5: chain(X, i, s, PK.seed, ADRS).
void Chain(const Ctx& c, const unsigned char* x, uint32_t i, uint32_t s, Adrs& adrs, unsigned char* out)
{
    const uint32_t n = c.P().n;
    unsigned char tmp[MAX_N];
    std::memcpy(tmp, x, n);
    for (uint32_t j = i; j < i + s; ++j) {
        adrs.SetHashAddress(j);
        c.F(adrs, tmp, tmp);
    }
    std::memcpy(out, tmp, n);
}

// Algorithm 8: wots_pkFromSig(sig, M, PK.seed, ADRS).
void WotsPkFromSig(const Ctx& c, const unsigned char* sig, const unsigned char* msg, Adrs& adrs, unsigned char* out)
{
    const Params& p = c.P();
    const uint32_t n = p.n;
    uint32_t digits[MAX_WOTS_LEN];
    WotsDigits(p, msg, digits);
    unsigned char tmp[MAX_WOTS_LEN * MAX_N];
    for (uint32_t i = 0; i < p.wots_len; ++i) {
        adrs.SetChainAddress(i);
        Chain(c, sig + static_cast<size_t>(i) * n, digits[i], W - 1 - digits[i], adrs, tmp + static_cast<size_t>(i) * n);
    }
    Adrs wotspk_adrs = adrs;
    wotspk_adrs.SetTypeAndClear(WOTS_PK);
    wotspk_adrs.SetKeyPairAddress(adrs.GetKeyPairAddress());
    c.T(wotspk_adrs, tmp, static_cast<size_t>(p.wots_len) * n, out);
}

// Algorithm 11: xmss_pkFromSig(idx, SIG_XMSS, M, PK.seed, ADRS).
void XmssPkFromSig(const Ctx& c, uint32_t idx, const unsigned char* sig_xmss, const unsigned char* msg,
                   Adrs& adrs, unsigned char* out)
{
    const Params& p = c.P();
    const uint32_t n = p.n;
    unsigned char node0[MAX_N];
    unsigned char node1[MAX_N];
    adrs.SetTypeAndClear(WOTS_HASH);
    adrs.SetKeyPairAddress(idx);
    const unsigned char* sig = sig_xmss;                                   // getWOTSSig
    const unsigned char* auth = sig_xmss + static_cast<size_t>(p.wots_len) * n; // getXMSSAUTH
    WotsPkFromSig(c, sig, msg, adrs, node0);
    adrs.SetTypeAndClear(TREE);
    adrs.SetTreeIndex(idx);
    for (uint32_t k = 0; k < p.hp; ++k) {
        adrs.SetTreeHeight(k + 1);
        const unsigned char* auth_k = auth + static_cast<size_t>(k) * n;
        if (((idx >> k) & 1) == 0) {
            adrs.SetTreeIndex(adrs.GetTreeIndex() / 2);
            c.H(adrs, node0, auth_k, node1);
        } else {
            adrs.SetTreeIndex((adrs.GetTreeIndex() - 1) / 2);
            c.H(adrs, auth_k, node0, node1);
        }
        std::memcpy(node0, node1, n);
    }
    std::memcpy(out, node0, n);
}

// Algorithm 17: fors_pkFromSig(SIG_FORS, md, PK.seed, ADRS).
void ForsPkFromSig(const Ctx& c, const unsigned char* sig_fors, const unsigned char* md, Adrs& adrs, unsigned char* out)
{
    const Params& p = c.P();
    const uint32_t n = p.n;
    uint32_t indices[MAX_FORS_K];
    Base2b(md, p.a, p.k, indices);
    unsigned char root[MAX_FORS_K * MAX_N];
    unsigned char node0[MAX_N];
    unsigned char node1[MAX_N];
    for (uint32_t i = 0; i < p.k; ++i) {
        const unsigned char* sk = sig_fors + static_cast<size_t>(i) * (p.a + 1) * n; // getSK
        adrs.SetTreeHeight(0);
        adrs.SetTreeIndex((i << p.a) + indices[i]);
        c.F(adrs, sk, node0);
        const unsigned char* auth = sk + n; // getAUTH
        for (uint32_t j = 0; j < p.a; ++j) {
            adrs.SetTreeHeight(j + 1);
            const unsigned char* auth_j = auth + static_cast<size_t>(j) * n;
            if (((indices[i] >> j) & 1) == 0) {
                adrs.SetTreeIndex(adrs.GetTreeIndex() / 2);
                c.H(adrs, node0, auth_j, node1);
            } else {
                adrs.SetTreeIndex((adrs.GetTreeIndex() - 1) / 2);
                c.H(adrs, auth_j, node0, node1);
            }
            std::memcpy(node0, node1, n);
        }
        std::memcpy(root + static_cast<size_t>(i) * n, node0, n);
    }
    Adrs forspk_adrs = adrs;
    forspk_adrs.SetTypeAndClear(FORS_ROOTS);
    forspk_adrs.SetKeyPairAddress(adrs.GetKeyPairAddress());
    c.T(forspk_adrs, root, static_cast<size_t>(p.k) * n, out);
}

} // namespace internal

// Algorithm 20: slh_verify_internal(M, SIG, PK), with Algorithm 13 (ht_verify) inline.
bool VerifyInternal(ParamSet ps,
                    std::span<const unsigned char> pk,
                    std::span<const unsigned char> msg,
                    std::span<const unsigned char> sig,
                    VerifyStats* stats)
{
    using namespace internal;
    const Params* pp = GetParams(ps);
    if (pp == nullptr) return false;
    const Params& p = *pp;
    const uint32_t n = p.n;
    if (pk.size() != p.pk_bytes) return false;
    if (sig.size() != p.sig_bytes) return false; // Algorithm 20 lines 1-3

    const unsigned char* pk_seed = pk.data();
    const unsigned char* pk_root = pk.data() + n;
    Ctx c{p, pk_seed, stats};

    const unsigned char* r = sig.data();                                        // SIG.getR()
    const unsigned char* sig_fors = sig.data() + n;                             // SIG.getSIG_FORS()
    const unsigned char* sig_ht = sig_fors + static_cast<size_t>(p.k) * (1 + p.a) * n; // SIG.getSIG_HT()

    unsigned char digest[MAX_M];
    c.HMsg(r, pk_root, msg, digest);
    uint64_t idx_tree;
    uint32_t idx_leaf;
    SplitDigest(p, digest, idx_tree, idx_leaf);

    Adrs adrs;
    adrs.SetTreeAddress(idx_tree);
    adrs.SetTypeAndClear(FORS_TREE);
    adrs.SetKeyPairAddress(idx_leaf);
    unsigned char pk_fors[MAX_N];
    ForsPkFromSig(c, sig_fors, digest /* md = first ceil(k*a/8) bytes */, adrs, pk_fors);

    // Algorithm 13: ht_verify(PK_FORS, SIG_HT, PK.seed, idx_tree, idx_leaf, PK.root).
    const size_t xmss_sig_bytes = static_cast<size_t>(p.wots_len + p.hp) * n;
    Adrs hadrs;
    hadrs.SetTreeAddress(idx_tree);
    unsigned char node[MAX_N];
    XmssPkFromSig(c, idx_leaf, sig_ht, pk_fors, hadrs, node);
    for (uint32_t j = 1; j < p.d; ++j) {
        idx_leaf = static_cast<uint32_t>(idx_tree & ((uint64_t{1} << p.hp) - 1));
        idx_tree >>= p.hp;
        hadrs.SetLayerAddress(j);
        hadrs.SetTreeAddress(idx_tree);
        XmssPkFromSig(c, idx_leaf, sig_ht + static_cast<size_t>(j) * xmss_sig_bytes, node, hadrs, node);
    }
    // Public data: an early-exit comparison is fine.
    return std::memcmp(node, pk_root, n) == 0;
}

// Algorithm 24: slh_verify(M, SIG, ctx, PK).
bool Verify(ParamSet ps,
            std::span<const unsigned char> pk,
            std::span<const unsigned char> msg,
            std::span<const unsigned char> ctx,
            std::span<const unsigned char> sig,
            VerifyStats* stats)
{
    if (ctx.size() > MAX_CONTEXT_BYTES) return false;
    const Params* pp = GetParams(ps);
    if (pp == nullptr) return false;
    // Check lengths before building M', so a malformed input costs nothing.
    if (pk.size() != pp->pk_bytes || sig.size() != pp->sig_bytes) return false;
    // M' = toByte(0, 1) || toByte(|ctx|, 1) || ctx || M
    std::vector<unsigned char> mprime;
    mprime.reserve(2 + ctx.size() + msg.size());
    mprime.push_back(0);
    mprime.push_back(static_cast<unsigned char>(ctx.size()));
    mprime.insert(mprime.end(), ctx.begin(), ctx.end());
    mprime.insert(mprime.end(), msg.begin(), msg.end());
    return VerifyInternal(ps, pk, mprime, sig, stats);
}

} // namespace slhdsa
