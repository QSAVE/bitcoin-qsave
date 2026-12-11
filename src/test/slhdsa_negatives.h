// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the negative suite for the SLH-DSA verifier. Header-only so that the
// unit tests (signatures made in the test) and the ACVP runner (official NIST
// signatures) run exactly the same mutations.
//
// Input: one tuple (parameter set, public key, message, context, signature)
// that verifies under the pure interface slhdsa::Verify. Every mutation below
// must make verification return false. A mutation that is accepted is recorded
// by class name and position.

#ifndef BITCOIN_TEST_SLHDSA_NEGATIVES_H
#define BITCOIN_TEST_SLHDSA_NEGATIVES_H

#include <crypto/slhdsa.h>

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace slhdsa_negatives {

using Bytes = std::vector<unsigned char>;

struct ClassCount {
    uint64_t tried{0};
    uint64_t rejected{0};
};

struct Result {
    std::map<std::string, ClassCount> by_class;
    std::vector<std::string> accepted; //!< descriptions of mutations that wrongly verified
    bool baseline_ok{false};

    uint64_t Tried() const
    {
        uint64_t t = 0;
        for (const auto& [k, v] : by_class) t += v.tried;
        return t;
    }
    uint64_t Rejected() const
    {
        uint64_t t = 0;
        for (const auto& [k, v] : by_class) t += v.rejected;
        return t;
    }
};

inline void Expect(Result& r, const std::string& cls, const std::string& where, bool verified)
{
    ClassCount& c = r.by_class[cls];
    ++c.tried;
    if (!verified) {
        ++c.rejected;
    } else {
        r.accepted.push_back(cls + " @ " + where);
    }
}

//! Flip one bit of `v` at absolute bit position `bit`.
inline Bytes Flip(const Bytes& v, size_t bit)
{
    Bytes o = v;
    o[bit / 8] ^= static_cast<unsigned char>(1u << (bit % 8));
    return o;
}

//! A deterministic bit position inside the n-byte element starting at byte `off`.
inline size_t BitIn(size_t off, uint32_t n, size_t salt)
{
    return off * 8 + (salt * 37 + 11) % (8 * static_cast<size_t>(n));
}

inline Result Run(slhdsa::ParamSet ps, const Bytes& pk, const Bytes& msg, const Bytes& ctx, const Bytes& sig)
{
    Result r;
    const slhdsa::Params* pp = slhdsa::GetParams(ps);
    if (!pp) return r;
    const slhdsa::Params& p = *pp;
    const uint32_t n = p.n;
    r.baseline_ok = slhdsa::Verify(ps, pk, msg, ctx, sig);
    if (!r.baseline_ok) return r;
    auto V = [&](const Bytes& pk_, const Bytes& msg_, const Bytes& ctx_, const Bytes& sig_) {
        return slhdsa::Verify(ps, pk_, msg_, ctx_, sig_);
    };

    const size_t fors_off = n;
    const size_t fors_tree_bytes = static_cast<size_t>(1 + p.a) * n;
    const size_t ht_off = fors_off + p.k * fors_tree_bytes;
    const size_t xmss_bytes = static_cast<size_t>(p.wots_len + p.hp) * n;

    // 1. R: every single bit.
    for (size_t bit = 0; bit < 8 * static_cast<size_t>(n); ++bit) {
        Expect(r, "bitflip-R", "bit " + std::to_string(bit), V(pk, msg, ctx, Flip(sig, bit)));
    }

    // 2. FORS: one bit in every n-byte element (each tree's secret value and each authentication node).
    for (uint32_t t = 0; t < p.k; ++t) {
        for (uint32_t e = 0; e < 1 + p.a; ++e) {
            const size_t off = fors_off + t * fors_tree_bytes + static_cast<size_t>(e) * n;
            Expect(r, e == 0 ? "bitflip-FORS-secret-value" : "bitflip-FORS-auth-node",
                   "tree " + std::to_string(t) + " element " + std::to_string(e),
                   V(pk, msg, ctx, Flip(sig, BitIn(off, n, t * 31 + e))));
        }
    }

    // 3. Hypertree: in every layer, one bit in every WOTS+ chain value and in every authentication node.
    for (uint32_t layer = 0; layer < p.d; ++layer) {
        for (uint32_t e = 0; e < p.wots_len + p.hp; ++e) {
            const size_t off = ht_off + layer * xmss_bytes + static_cast<size_t>(e) * n;
            Expect(r, e < p.wots_len ? "bitflip-HT-WOTS-chain-value" : "bitflip-HT-auth-node",
                   "layer " + std::to_string(layer) + " element " + std::to_string(e),
                   V(pk, msg, ctx, Flip(sig, BitIn(off, n, layer * 131 + e))));
        }
    }
    // 3b. The last bit of the signature.
    Expect(r, "bitflip-last-bit", "last", V(pk, msg, ctx, Flip(sig, sig.size() * 8 - 1)));

    // 4. Public key: every single bit of PK.seed and PK.root.
    for (size_t bit = 0; bit < pk.size() * 8; ++bit) {
        Expect(r, bit < 8 * static_cast<size_t>(n) ? "bitflip-PK.seed" : "bitflip-PK.root",
               "bit " + std::to_string(bit), V(Flip(pk, bit), msg, ctx, sig));
    }

    // 5. Message: every bit of the first 32 bytes (or all of it), the last bit, and length changes.
    {
        const size_t lim = msg.size() < 32 ? msg.size() : 32;
        for (size_t bit = 0; bit < lim * 8; ++bit) {
            Expect(r, "bitflip-message", "bit " + std::to_string(bit), V(pk, Flip(msg, bit), ctx, sig));
        }
        if (!msg.empty()) {
            Expect(r, "bitflip-message", "last bit", V(pk, Flip(msg, msg.size() * 8 - 1), ctx, sig));
            Bytes shorter(msg.begin(), msg.end() - 1);
            Expect(r, "message-truncated", "minus one byte", V(pk, shorter, ctx, sig));
            Expect(r, "message-truncated", "empty", V(pk, Bytes{}, ctx, sig));
            Bytes shifted(msg.begin() + 1, msg.end());
            Expect(r, "message-truncated", "minus first byte", V(pk, shifted, ctx, sig));
        }
        Bytes longer = msg;
        longer.push_back(0);
        Expect(r, "message-extended", "plus 0x00", V(pk, longer, ctx, sig));
        Bytes pre = msg;
        pre.insert(pre.begin(), 0);
        Expect(r, "message-extended", "0x00 prepended", V(pk, pre, ctx, sig));
    }

    // 6. Signature length. Truncations at every component boundary and by one
    // byte; extensions by one byte and by one element.
    {
        const std::vector<size_t> lens = {0, 1, n, fors_off + fors_tree_bytes, ht_off, ht_off + xmss_bytes,
                                          sig.size() - n, sig.size() - 1};
        for (size_t l : lens) {
            if (l >= sig.size()) continue;
            Expect(r, "signature-truncated", "length " + std::to_string(l), V(pk, msg, ctx, Bytes(sig.begin(), sig.begin() + l)));
        }
        Bytes drop_front(sig.begin() + 1, sig.end());
        Expect(r, "signature-truncated", "first byte dropped", V(pk, msg, ctx, drop_front));
        for (size_t extra : {size_t{1}, size_t{n}, sig.size()}) {
            Bytes e = sig;
            e.resize(sig.size() + extra, 0);
            Expect(r, "signature-extended", "plus " + std::to_string(extra) + " zero bytes", V(pk, msg, ctx, e));
        }
        Bytes pre = sig;
        pre.insert(pre.begin(), 0);
        Expect(r, "signature-extended", "0x00 prepended", V(pk, msg, ctx, pre));
    }

    // 7. Public key length.
    {
        for (size_t l : {size_t{0}, size_t{1}, size_t{n}, pk.size() - 1}) {
            Expect(r, "pk-truncated", "length " + std::to_string(l), V(Bytes(pk.begin(), pk.begin() + l), msg, ctx, sig));
        }
        for (size_t extra : {size_t{1}, size_t{n}, pk.size()}) {
            Bytes e = pk;
            e.resize(pk.size() + extra, 0);
            Expect(r, "pk-extended", "plus " + std::to_string(extra), V(e, msg, ctx, sig));
        }
    }

    // 8. Context string: the same signature under any other context.
    {
        Bytes c1 = ctx;
        c1.push_back(0);
        Expect(r, "wrong-context", "ctx plus 0x00", V(pk, msg, c1, sig));
        Bytes c2 = {'Q', 'D', '5'};
        if (c2 == ctx) c2.push_back('x');
        Expect(r, "wrong-context", "ctx = other string", V(pk, msg, c2, sig));
        if (!ctx.empty()) {
            Expect(r, "wrong-context", "empty ctx", V(pk, msg, Bytes{}, sig));
            Expect(r, "wrong-context", "ctx bit flipped", V(pk, msg, Flip(ctx, 0), sig));
            Bytes c3(ctx.begin(), ctx.end() - 1);
            Expect(r, "wrong-context", "ctx minus last byte", V(pk, msg, c3, sig));
        }
        Bytes c256(256, 0x41);
        Expect(r, "wrong-context", "256-byte ctx (over the FIPS 205 limit)", V(pk, msg, c256, sig));
        // Moving a byte across the ctx/message boundary must not verify.
        if (!msg.empty() && ctx.size() < 255) {
            Bytes c4 = ctx;
            c4.push_back(msg[0]);
            Bytes m4(msg.begin() + 1, msg.end());
            Expect(r, "wrong-context", "first message byte moved into ctx", V(pk, m4, c4, sig));
        }
        // The pure signature is over M' = 0x00 || |ctx| || ctx || M; it must not
        // verify as an internal-interface signature over M itself.
        Expect(r, "interface-confusion", "pure signature checked by VerifyInternal over M",
               slhdsa::VerifyInternal(ps, pk, msg, sig));
    }

    // 9. Any other parameter set, with the inputs as they are and with the
    // signature cut or zero-padded to that set's length.
    for (uint8_t b = 0; b < 255; ++b) {
        const slhdsa::Params* q = slhdsa::GetParams(b);
        if (!q || q->id == ps) continue;
        Expect(r, "other-parameter-set", std::string(q->name) + " as-is", slhdsa::Verify(q->id, pk, msg, ctx, sig));
        Bytes s2 = sig;
        s2.resize(q->sig_bytes, 0);
        Bytes k2 = pk;
        k2.resize(q->pk_bytes, 0);
        Expect(r, "other-parameter-set", std::string(q->name) + " lengths forced", slhdsa::Verify(q->id, k2, msg, ctx, s2));
    }
    // 9b. Unknown parameter-set selector bytes.
    for (int b : {0, 1, 19, 26, 255}) {
        Expect(r, "unknown-parameter-set", "selector " + std::to_string(b),
               slhdsa::Verify(static_cast<slhdsa::ParamSet>(b), pk, msg, ctx, sig));
    }

    // 10. Structure: components moved or blanked.
    {
        Bytes z(sig.size(), 0);
        Expect(r, "structure", "all-zero signature", V(pk, msg, ctx, z));
        Bytes s = sig; // swap FORS tree 0 and tree 1
        for (size_t i = 0; i < fors_tree_bytes; ++i) std::swap(s[fors_off + i], s[fors_off + fors_tree_bytes + i]);
        Expect(r, "structure", "FORS trees 0 and 1 swapped", V(pk, msg, ctx, s));
        s = sig; // swap hypertree layers 0 and 1
        for (size_t i = 0; i < xmss_bytes; ++i) std::swap(s[ht_off + i], s[ht_off + xmss_bytes + i]);
        Expect(r, "structure", "hypertree layers 0 and 1 swapped", V(pk, msg, ctx, s));
        s = sig; // R zeroed
        for (size_t i = 0; i < n; ++i) s[i] = 0;
        Expect(r, "structure", "R zeroed", V(pk, msg, ctx, s));
        s = sig; // top-layer authentication path zeroed
        for (size_t i = sig.size() - static_cast<size_t>(p.hp) * n; i < sig.size(); ++i) s[i] = 0;
        Expect(r, "structure", "top authentication path zeroed", V(pk, msg, ctx, s));
        Bytes k = pk; // PK.seed and PK.root swapped
        for (size_t i = 0; i < n; ++i) std::swap(k[i], k[n + i]);
        Expect(r, "structure", "PK.seed and PK.root swapped", V(k, msg, ctx, sig));
    }
    return r;
}

} // namespace slhdsa_negatives

#endif // BITCOIN_TEST_SLHDSA_NEGATIVES_H
