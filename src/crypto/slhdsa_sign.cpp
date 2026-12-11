// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: SLH-DSA key generation and signing, FIPS 205 (August 2024), SHA-2
// parameter sets. See crypto/slhdsa_sign.h. Algorithm numbers are FIPS 205's.
// The recursions of Algorithms 9 and 15 are implemented as written.

#include <crypto/slhdsa_sign.h>

#include <crypto/hmac_sha256.h>
#include <crypto/hmac_sha512.h>
#include <crypto/slhdsa_internal.h>
#include <support/cleanse.h>

#include <cstring>

namespace slhdsa {

namespace {

using namespace internal;

// Algorithm 5 on a secret start value, in place, with no stack copy left behind.
// The step count s is a function of the public message digest (or the constant
// w - 1 in key generation).
void ChainInPlace(const Ctx& c, unsigned char* x, uint32_t i, uint32_t s, Adrs& adrs)
{
    for (uint32_t j = i; j < i + s; ++j) {
        adrs.SetHashAddress(j);
        c.F(adrs, x, x);
    }
}

// Algorithm 6: wots_pkGen(SK.seed, PK.seed, ADRS).
void WotsPkGen(const Ctx& c, const unsigned char* sk_seed, Adrs& adrs, unsigned char* out)
{
    const Params& p = c.P();
    const uint32_t n = p.n;
    Adrs sk_adrs = adrs;
    sk_adrs.SetTypeAndClear(WOTS_PRF);
    sk_adrs.SetKeyPairAddress(adrs.GetKeyPairAddress());
    unsigned char tmp[MAX_WOTS_LEN * MAX_N];
    for (uint32_t i = 0; i < p.wots_len; ++i) {
        unsigned char* t = tmp + static_cast<size_t>(i) * n;
        sk_adrs.SetChainAddress(i);
        c.PRF(sk_adrs, sk_seed, t);
        adrs.SetChainAddress(i);
        ChainInPlace(c, t, 0, W - 1, adrs);
    }
    Adrs wotspk_adrs = adrs;
    wotspk_adrs.SetTypeAndClear(WOTS_PK);
    wotspk_adrs.SetKeyPairAddress(adrs.GetKeyPairAddress());
    c.T(wotspk_adrs, tmp, static_cast<size_t>(p.wots_len) * n, out);
    // tmp holds chain ends (public values), but wipe it anyway: it held the
    // chain starts while the loop ran.
    memory_cleanse(tmp, sizeof(tmp));
}

// Algorithm 7: wots_sign(M, SK.seed, PK.seed, ADRS). Writes len*n bytes.
void WotsSign(const Ctx& c, const unsigned char* msg, const unsigned char* sk_seed, Adrs& adrs, unsigned char* sig)
{
    const Params& p = c.P();
    const uint32_t n = p.n;
    uint32_t digits[MAX_WOTS_LEN];
    WotsDigits(p, msg, digits);
    Adrs sk_adrs = adrs;
    sk_adrs.SetTypeAndClear(WOTS_PRF);
    sk_adrs.SetKeyPairAddress(adrs.GetKeyPairAddress());
    for (uint32_t i = 0; i < p.wots_len; ++i) {
        unsigned char* s = sig + static_cast<size_t>(i) * n;
        sk_adrs.SetChainAddress(i);
        c.PRF(sk_adrs, sk_seed, s);
        adrs.SetChainAddress(i);
        ChainInPlace(c, s, 0, digits[i], adrs);
    }
}

// Algorithm 9: xmss_node(SK.seed, i, z, PK.seed, ADRS).
void XmssNode(const Ctx& c, const unsigned char* sk_seed, uint32_t i, uint32_t z, Adrs& adrs, unsigned char* out)
{
    if (z == 0) {
        adrs.SetTypeAndClear(WOTS_HASH);
        adrs.SetKeyPairAddress(i);
        WotsPkGen(c, sk_seed, adrs, out);
    } else {
        unsigned char lnode[MAX_N];
        unsigned char rnode[MAX_N];
        XmssNode(c, sk_seed, 2 * i, z - 1, adrs, lnode);
        XmssNode(c, sk_seed, 2 * i + 1, z - 1, adrs, rnode);
        adrs.SetTypeAndClear(TREE);
        adrs.SetTreeHeight(z);
        adrs.SetTreeIndex(i);
        c.H(adrs, lnode, rnode, out);
    }
}

// Algorithm 10: xmss_sign(M, SK.seed, idx, PK.seed, ADRS). Writes (len + h')*n bytes.
void XmssSign(const Ctx& c, const unsigned char* msg, const unsigned char* sk_seed, uint32_t idx, Adrs& adrs,
              unsigned char* sig_xmss)
{
    const Params& p = c.P();
    const uint32_t n = p.n;
    unsigned char* auth = sig_xmss + static_cast<size_t>(p.wots_len) * n;
    for (uint32_t j = 0; j < p.hp; ++j) {
        const uint32_t k = (idx >> j) ^ 1;
        XmssNode(c, sk_seed, k, j, adrs, auth + static_cast<size_t>(j) * n);
    }
    adrs.SetTypeAndClear(WOTS_HASH);
    adrs.SetKeyPairAddress(idx);
    WotsSign(c, msg, sk_seed, adrs, sig_xmss);
}

// Algorithm 14: fors_skGen(SK.seed, PK.seed, ADRS, idx).
void ForsSkGen(const Ctx& c, const unsigned char* sk_seed, const Adrs& adrs, uint32_t idx, unsigned char* out)
{
    Adrs sk_adrs = adrs;
    sk_adrs.SetTypeAndClear(FORS_PRF);
    sk_adrs.SetKeyPairAddress(adrs.GetKeyPairAddress());
    sk_adrs.SetTreeIndex(idx);
    c.PRF(sk_adrs, sk_seed, out);
}

// Algorithm 15: fors_node(SK.seed, i, z, PK.seed, ADRS).
void ForsNode(const Ctx& c, const unsigned char* sk_seed, uint32_t i, uint32_t z, Adrs& adrs, unsigned char* out)
{
    if (z == 0) {
        unsigned char sk[MAX_N];
        ForsSkGen(c, sk_seed, adrs, i, sk);
        adrs.SetTreeHeight(0);
        adrs.SetTreeIndex(i);
        c.F(adrs, sk, out);
        memory_cleanse(sk, sizeof(sk));
    } else {
        unsigned char lnode[MAX_N];
        unsigned char rnode[MAX_N];
        ForsNode(c, sk_seed, 2 * i, z - 1, adrs, lnode);
        ForsNode(c, sk_seed, 2 * i + 1, z - 1, adrs, rnode);
        adrs.SetTreeHeight(z);
        adrs.SetTreeIndex(i);
        c.H(adrs, lnode, rnode, out);
    }
}

// Algorithm 16: fors_sign(md, SK.seed, PK.seed, ADRS). Writes k*(1+a)*n bytes.
void ForsSign(const Ctx& c, const unsigned char* md, const unsigned char* sk_seed, Adrs& adrs, unsigned char* sig_fors)
{
    const Params& p = c.P();
    const uint32_t n = p.n;
    uint32_t indices[MAX_FORS_K];
    Base2b(md, p.a, p.k, indices);
    unsigned char* o = sig_fors;
    for (uint32_t i = 0; i < p.k; ++i) {
        ForsSkGen(c, sk_seed, adrs, (i << p.a) + indices[i], o);
        o += n;
        for (uint32_t j = 0; j < p.a; ++j) {
            const uint32_t s = (indices[i] >> j) ^ 1;
            ForsNode(c, sk_seed, (i << (p.a - j)) + s, j, adrs, o);
            o += n;
        }
    }
}

// PRF_msg(SK.prf, opt_rand, M), sections 11.2.1 and 11.2.2:
//   n = 16:     Trunc_n(HMAC-SHA-256(SK.prf, opt_rand || M))
//   n = 24, 32: Trunc_n(HMAC-SHA-512(SK.prf, opt_rand || M))
void PrfMsg(const Params& p, const unsigned char* sk_prf, const unsigned char* opt_rand,
            std::span<const unsigned char> msg, unsigned char* out)
{
    if (p.n == 16) {
        unsigned char full[CHMAC_SHA256::OUTPUT_SIZE];
        CHMAC_SHA256 h{sk_prf, p.n};
        h.Write(opt_rand, p.n).Write(msg.data(), msg.size()).Finalize(full);
        std::memcpy(out, full, p.n);
        memory_cleanse(full, sizeof(full));
        memory_cleanse(&h, sizeof(h));
    } else {
        unsigned char full[CHMAC_SHA512::OUTPUT_SIZE];
        CHMAC_SHA512 h{sk_prf, p.n};
        h.Write(opt_rand, p.n).Write(msg.data(), msg.size()).Finalize(full);
        std::memcpy(out, full, p.n);
        memory_cleanse(full, sizeof(full));
        memory_cleanse(&h, sizeof(h));
    }
}

} // namespace

// Algorithm 18: slh_keygen_internal(SK.seed, SK.prf, PK.seed).
bool KeyGenInternal(ParamSet ps,
                    std::span<const unsigned char> sk_seed,
                    std::span<const unsigned char> sk_prf,
                    std::span<const unsigned char> pk_seed,
                    SecretKey& sk,
                    std::vector<unsigned char>& pk,
                    HashStats* stats)
{
    const Params* pp = GetParams(ps);
    if (pp == nullptr) return false;
    const Params& p = *pp;
    const uint32_t n = p.n;
    if (sk_seed.size() != n || sk_prf.size() != n || pk_seed.size() != n) return false;

    Ctx c{p, pk_seed.data(), stats, /*secret=*/true};
    Adrs adrs;
    adrs.SetLayerAddress(p.d - 1);
    unsigned char pk_root[MAX_N];
    XmssNode(c, sk_seed.data(), 0, p.hp, adrs, pk_root);

    sk.assign(p.sk_bytes, 0);
    std::memcpy(sk.data(), sk_seed.data(), n);
    std::memcpy(sk.data() + n, sk_prf.data(), n);
    std::memcpy(sk.data() + 2 * n, pk_seed.data(), n);
    std::memcpy(sk.data() + 3 * n, pk_root, n);
    pk.assign(p.pk_bytes, 0);
    std::memcpy(pk.data(), pk_seed.data(), n);
    std::memcpy(pk.data() + n, pk_root, n);
    return true;
}

// Algorithm 19: slh_sign_internal(M, SK, addrnd), with Algorithm 12 (ht_sign) inline.
bool SignInternal(ParamSet ps,
                  std::span<const unsigned char> sk,
                  std::span<const unsigned char> msg,
                  std::span<const unsigned char> addrnd,
                  std::vector<unsigned char>& sig,
                  HashStats* stats)
{
    sig.clear();
    const Params* pp = GetParams(ps);
    if (pp == nullptr) return false;
    const Params& p = *pp;
    const uint32_t n = p.n;
    if (sk.size() != p.sk_bytes) return false;
    if (!addrnd.empty() && addrnd.size() != n) return false;

    const unsigned char* sk_seed = sk.data();
    const unsigned char* sk_prf = sk.data() + n;
    const unsigned char* pk_seed = sk.data() + 2 * n;
    const unsigned char* pk_root = sk.data() + 3 * n;
    Ctx c{p, pk_seed, stats, /*secret=*/true};

    sig.assign(p.sig_bytes, 0);
    unsigned char* r = sig.data();
    unsigned char* sig_fors = sig.data() + n;
    unsigned char* sig_ht = sig_fors + static_cast<size_t>(p.k) * (1 + p.a) * n;

    // opt_rand <- addrnd, or PK.seed for the deterministic variant.
    const unsigned char* opt_rand = addrnd.empty() ? pk_seed : addrnd.data();
    PrfMsg(p, sk_prf, opt_rand, msg, r);

    unsigned char digest[MAX_M];
    c.HMsg(r, pk_root, msg, digest);
    uint64_t idx_tree;
    uint32_t idx_leaf;
    SplitDigest(p, digest, idx_tree, idx_leaf);

    Adrs adrs;
    adrs.SetTreeAddress(idx_tree);
    adrs.SetTypeAndClear(FORS_TREE);
    adrs.SetKeyPairAddress(idx_leaf);
    ForsSign(c, digest, sk_seed, adrs, sig_fors);
    unsigned char pk_fors[MAX_N];
    ForsPkFromSig(c, sig_fors, digest, adrs, pk_fors);

    // Algorithm 12: ht_sign(PK_FORS, SK.seed, PK.seed, idx_tree, idx_leaf).
    const size_t xmss_sig_bytes = static_cast<size_t>(p.wots_len + p.hp) * n;
    Adrs hadrs;
    hadrs.SetTreeAddress(idx_tree);
    unsigned char root[MAX_N];
    XmssSign(c, pk_fors, sk_seed, idx_leaf, hadrs, sig_ht);
    XmssPkFromSig(c, idx_leaf, sig_ht, pk_fors, hadrs, root);
    for (uint32_t j = 1; j < p.d; ++j) {
        idx_leaf = static_cast<uint32_t>(idx_tree & ((uint64_t{1} << p.hp) - 1));
        idx_tree >>= p.hp;
        hadrs.SetLayerAddress(j);
        hadrs.SetTreeAddress(idx_tree);
        unsigned char* sig_tmp = sig_ht + static_cast<size_t>(j) * xmss_sig_bytes;
        XmssSign(c, root, sk_seed, idx_leaf, hadrs, sig_tmp);
        if (j < p.d - 1) {
            XmssPkFromSig(c, idx_leaf, sig_tmp, root, hadrs, root);
        }
    }

    // Self-check (not in Algorithm 19; changes no output): never release a
    // signature that does not verify under this key's own public key.
    const unsigned char* pk = sk.data() + 2 * n;
    if (!VerifyInternal(ps, {pk, p.pk_bytes}, msg, sig)) {
        memory_cleanse(sig.data(), sig.size());
        sig.clear();
        return false;
    }
    return true;
}

// Algorithm 22: slh_sign(M, ctx, SK).
bool Sign(ParamSet ps,
          std::span<const unsigned char> sk,
          std::span<const unsigned char> msg,
          std::span<const unsigned char> ctx,
          std::span<const unsigned char> addrnd,
          std::vector<unsigned char>& sig)
{
    sig.clear();
    if (ctx.size() > MAX_CONTEXT_BYTES) return false;
    std::vector<unsigned char> mprime;
    mprime.reserve(2 + ctx.size() + msg.size());
    mprime.push_back(0);
    mprime.push_back(static_cast<unsigned char>(ctx.size()));
    mprime.insert(mprime.end(), ctx.begin(), ctx.end());
    mprime.insert(mprime.end(), msg.begin(), msg.end());
    return SignInternal(ps, sk, mprime, addrnd, sig);
}

} // namespace slhdsa
