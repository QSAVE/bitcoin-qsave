// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Internal band helpers for unified_seed_stark.cpp (single row-stacked
// narrow STARK). Included only by unified_seed_stark.cpp.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_UNIFIED_BANDS_INL_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_UNIFIED_BANDS_INL_H

#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/poseidon.h>

#include <array>
#include <cstdint>
#include <utility>
#include <vector>

namespace QSAVE::seedproof::unified::detail {

using stark::Fp;
using stark::Fp2;

// Powers of two 2^0..2^32 in Fp.
struct Pow2Tab {
    Fp v[33];
    Pow2Tab()
    {
        Fp f = Fp::One();
        for (int i = 0; i <= 32; ++i) { v[i] = f; f = f + f; }
    }
};
inline const Pow2Tab& P2() { static const Pow2Tab t; return t; }

inline Fp2 MulF(const Fp2& x, const Fp& s) { return Fp2(x.a * s, x.b * s); }
inline Fp MulF(const Fp& x, const Fp& s) { return x * s; }
inline Fp2 FromFp(const Fp& x, Fp2*) { return Fp2(x, Fp::Zero()); }
inline stark::Fp3 MulF(const stark::Fp3& x, const Fp& s) { return x.MulBase(s); }
inline stark::Fp3 FromFp(const Fp& x, stark::Fp3*) { return stark::Fp3(x); }
inline Fp FromFp(const Fp& x, Fp*) { return x; }

#ifdef QSAVE_SEEDPROOF_DISHONEST_PROVER
// TEST-ONLY. A value together with its first derivatives with respect to the cells of one
// row and of the next (variables 0..W-1 and W..2W-1), kept sparse. Evaluating the
// constraint emitters over this type gives the Jacobian of every constraint at a witness
// in one pass (the multi-cell rank test; see testonly::KernelSweep).
struct SparseDual {
    Fp v{};
    std::vector<std::pair<uint16_t, Fp>> g; //!< (variable, d/d variable), sorted, non-zero entries only
    bool dep{false};                        //!< depends on some variable
    bool nl{false};                         //!< ... and not linearly (two dependent factors were multiplied)
};
inline void SdCombine(std::vector<std::pair<uint16_t, Fp>>& out,
                      const std::vector<std::pair<uint16_t, Fp>>& a, const Fp& ca,
                      const std::vector<std::pair<uint16_t, Fp>>& b, const Fp& cb)
{
    out.clear();
    out.reserve(a.size() + b.size());
    size_t i = 0, j = 0;
    while (i < a.size() || j < b.size()) {
        if (j == b.size() || (i < a.size() && a[i].first < b[j].first)) {
            const Fp x = a[i].second * ca;
            if (!x.IsZero()) out.emplace_back(a[i].first, x);
            ++i;
        } else if (i == a.size() || b[j].first < a[i].first) {
            const Fp x = b[j].second * cb;
            if (!x.IsZero()) out.emplace_back(b[j].first, x);
            ++j;
        } else {
            const Fp x = a[i].second * ca + b[j].second * cb;
            if (!x.IsZero()) out.emplace_back(a[i].first, x);
            ++i; ++j;
        }
    }
}
inline SparseDual operator+(const SparseDual& a, const SparseDual& b)
{
    SparseDual r;
    r.v = a.v + b.v;
    r.dep = a.dep || b.dep;
    r.nl = a.nl || b.nl;
    if (b.g.empty()) r.g = a.g;
    else if (a.g.empty()) r.g = b.g;
    else SdCombine(r.g, a.g, Fp::One(), b.g, Fp::One());
    return r;
}
inline SparseDual operator-(const SparseDual& a, const SparseDual& b)
{
    SparseDual r;
    r.v = a.v - b.v;
    r.dep = a.dep || b.dep;
    r.nl = a.nl || b.nl;
    if (b.g.empty()) r.g = a.g;
    else SdCombine(r.g, a.g, Fp::One(), b.g, Fp::Zero() - Fp::One());
    return r;
}
inline SparseDual MulF(const SparseDual& x, const Fp& s)
{
    SparseDual r;
    if (s.IsZero()) return r;
    r.v = x.v * s;
    r.dep = x.dep;
    r.nl = x.nl;
    r.g = x.g;
    for (auto& e : r.g) e.second = e.second * s;
    return r;
}
inline SparseDual operator*(const SparseDual& a, const SparseDual& b)
{
    // A factor that depends on no variable is a constant: zero kills the product (an
    // inactive selector), anything else scales it.
    if (!a.dep) return MulF(b, a.v);
    if (!b.dep) return MulF(a, b.v);
    SparseDual r;
    r.v = a.v * b.v;
    r.dep = true;
    r.nl = true;
    SdCombine(r.g, a.g, b.v, b.g, a.v);
    return r;
}
inline SparseDual FromFp(const Fp& x, SparseDual*) { SparseDual r; r.v = x; return r; }
#endif

// ============================================================================
// SHA-512 Constants (FIPS 180-4)
// ============================================================================
inline constexpr uint64_t SHA512_IV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
};
inline constexpr uint64_t SHA512_K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

// ============================================================================
// Renes-Costello-Batina Algorithm 7 (Complete Projective Addition on y^2=x^3+7)
// Exact 18 chains (roles 12..29 of ec_complete_air.cpp) mapped onto 14 banks:
//   0:AX, 1:AY, 2:AZ  (persistent accumulator)
//   3:at0, 4:at1, 5:at2, 6:at3, 7:at4, 8:b3t2, 9:b3Y3, 10:t0b3,
//   11:s11 (aX3 -> aX3o), 12:s12 (at2o -> aY3o -> nax), 13:s13 (at1o -> at0o -> nay)
// Wait: let's verify zero bank clobbering across all 18 chains!
//   0: at0(3)  = AX(0) * QX
//   1: at1(4)  = AY(1) * QY
//   2: at2(5)  = AZ(2) * QZ
//   3: at3(6)  = (AX+AY) * (QX+QY)
//   4: at4(7)  = (AY+AZ) * (QY+QZ)
//   5: aX3(11) = (AX+AZ) * (QX+QZ)
//   6: b3t2(8) = 21 * at2(5)
//   7: b3Y3(9) = 21 * (aX3(11) - at0(3) - at2(5))   [aX3(11) dead after 7]
//   8: t0b3(10)= 3 * at0(3)
//   9: aX3o(11)= (at4(7) - at1(4) - at2(5)) * b3Y3(9)
//  10: at2o(12)= (at3(6) - at0(3) - at1(4)) * (at1(4) - b3t2(8))
//  11: aY3o(9) = b3Y3(9) * t0b3(10)                [b3Y3(9) dead after 11 -> overwritten by aY3o!]
//  12: at1o(13)= (at1(4) - b3t2(8)) * (at1(4) + b3t2(8))
//  13: at0o(6) = t0b3(10) * (at3(6) - at0(3) - at1(4)) [at3(6) dead after 13 -> overwritten by at0o!]
//  14: aZ3o(7) = (at1(4) + b3t2(8)) * (at4(7) - at1(4) - at2(5)) [at4(7) dead after 14 -> overwritten by aZ3o!]
//  15: nax(3)  = at2o(12) - aX3o(11)               [at0(3) dead after 13 -> overwritten by nax!]
//  16: nay(4)  = at1o(13) + aY3o(9)                [at1(4) dead after 14 -> overwritten by nay!]
//  17: naz(5)  = aZ3o(7) + at0o(6)                 [at2(5) dead after 14 -> overwritten by naz!]
// Then on STEP_NEXT: nxt.AX(0)=nax(3), nxt.AY(1)=nay(4), nxt.AZ(2)=naz(5)!
// ZERO clobbering, 14 banks exact!
// Special bank ids for Q = bit ? (Gx, Gy, 1) : (0, 1, 0):
//   BANK_ONE = -1, BANK_QX = -2, BANK_QY = -3, BANK_QZ = -4.
// ============================================================================
inline constexpr int U_BANK_ONE = -1;
inline constexpr int U_BANK_QX = -2;
inline constexpr int U_BANK_QY = -3;
inline constexpr int U_BANK_QZ = -4;

struct Alg7Term { int coeff; int bank; };
struct Alg7Chain { int out; std::vector<Alg7Term> A, B; };

inline const std::vector<Alg7Chain>& Alg7Chains()
{
    static const std::vector<Alg7Chain> C = {
        /* 0  at0  */ {3,  {{1,0}}, {{1,U_BANK_QX}}},
        /* 1  at1  */ {4,  {{1,1}}, {{1,U_BANK_QY}}},
        /* 2  at2  */ {5,  {{1,2}}, {{1,U_BANK_QZ}}},
        /* 3  at3  */ {6,  {{1,0},{1,1}}, {{1,U_BANK_QX},{1,U_BANK_QY}}},
        /* 4  at4  */ {7,  {{1,1},{1,2}}, {{1,U_BANK_QY},{1,U_BANK_QZ}}},
        /* 5  aX3  */ {11, {{1,0},{1,2}}, {{1,U_BANK_QX},{1,U_BANK_QZ}}},
        /* 6  b3t2 */ {8,  {{21,5}}, {{1,U_BANK_ONE}}},
        /* 7  b3Y3 */ {9,  {{21,11},{-21,3},{-21,5}}, {{1,U_BANK_ONE}}},
        /* 8  t0b3 */ {10, {{3,3}}, {{1,U_BANK_ONE}}},
        /* 9  aX3o */ {11, {{1,7},{-1,4},{-1,5}}, {{1,9}}},
        /* 10 at2o */ {12, {{1,6},{-1,3},{-1,4}}, {{1,4},{-1,8}}},
        /* 11 aY3o */ {9,  {{1,9}}, {{1,10}}},
        /* 12 at1o */ {13, {{1,4},{-1,8}}, {{1,4},{1,8}}},
        /* 13 at0o */ {6,  {{1,10}}, {{1,6},{-1,3},{-1,4}}},
        /* 14 aZ3o */ {7,  {{1,4},{1,8}}, {{1,7},{-1,4},{-1,5}}},
        /* 15 nax  */ {3,  {{1,12},{-1,11}}, {{1,U_BANK_ONE}}},
        /* 16 nay  */ {4,  {{1,13},{1,9}}, {{1,U_BANK_ONE}}},
        /* 17 naz  */ {5,  {{1,7},{1,6}}, {{1,U_BANK_ONE}}},
    };
    return C;
}

// ============================================================================
// Band P: Poseidon Cx (QD4-POK-v2, 30 rounds, degree-3 split S-box -> deg <= 4)
// ============================================================================
template <typename F, typename Emit>
void EmitPoseidonRow(const F* cur, const F* nxt, const F& sel_full, const F& sel_part,
                     const F* rc12, uint32_t col_st, uint32_t col_y, uint32_t col_z, uint32_t col_w,
                     Emit&& emit)
{
    static const auto mds = stark::LoadMDSMatrix();
    const F sel_any = sel_full + sel_part;
    F after_sbox[12];
    for (int j = 0; j < 12; ++j) {
        const F s = cur[col_st + j] + rc12[j];
        const F y = cur[col_y + j];
        const F z = cur[col_z + j];
        const F w = cur[col_w + j];
        const F gate = (j == 0) ? sel_any : sel_full;
        emit(gate * (y - s * s));
        emit(gate * (z - s * y));
        emit(gate * (w - y * y * z));
        after_sbox[j] = (j == 0) ? w : (sel_full * w + sel_part * s);
    }
    for (int i = 0; i < 12; ++i) {
        F sum{};
        for (int j = 0; j < 12; ++j) sum = sum + MulF(after_sbox[j], mds[i * 12 + j]);
        emit(sel_any * (nxt[col_st + i] - sum));
    }
}

// ============================================================================
// Bitwise field polynomial helpers (template over Fp / Fp2)
// ============================================================================
template <typename F>
inline F Xor2F(const F& a, const F& b)
{
    return a + b - MulF(a * b, Fp(2));
}
template <typename F>
inline F Xor3F(const F& a, const F& b, const F& c)
{
    return a + b + c - MulF(a * b + a * c + b * c, Fp(2)) + MulF(a * b * c, Fp(4));
}

// ============================================================================
// Band S: SHA-256 1-row-per-round constraint emitter (template over Fp/Fp2,
// mirrors sha_air.cpp verbatim; max degree = 4).
// ============================================================================
template <typename F, typename Emit>
void EmitSha256Row(const F* cur_289, const F* nxt_8,
                   const F& k_ctrl, const F& w_cur, const F& w_m2, const F& w_m7,
                   const F& w_m15, const F& w_m16,
                   const F& sel_active, const F& sel_sched, const F& sel_notlast,
                   Emit&& emit)
{
    const Pow2Tab& pw = P2();
    const F one = FromFp(Fp::One(), static_cast<F*>(nullptr));
    const Fp two32 = pw.v[32];
    auto bit = [&](uint32_t bank, uint32_t i) -> const F& { return cur_289[16 + bank * 32 + i]; };
    auto carry = [&](uint32_t bank) -> F {
        const uint32_t b = 16 + 256 + 2 + bank * 3;
        return cur_289[b] + MulF(cur_289[b + 1], Fp(2)) + MulF(cur_289[b + 2], Fp(4));
    };
    auto recomp = [&](uint32_t bank) -> F {
        F acc{};
        for (uint32_t j = 0; j < 32; ++j) acc = acc + MulF(bit(bank, j), pw.v[j]);
        return acc;
    };
    auto xor3Rot = [&](uint32_t bank, uint32_t r0, uint32_t r1, uint32_t r2, bool shr2) -> F {
        F acc{};
        for (uint32_t j = 0; j < 32; ++j) {
            const F b0 = bit(bank, (j + r0) & 31);
            const F b1 = bit(bank, (j + r1) & 31);
            if (!shr2) {
                acc = acc + MulF(Xor3F(b0, b1, bit(bank, (j + r2) & 31)), pw.v[j]);
            } else if (j + r2 < 32) {
                acc = acc + MulF(Xor3F(b0, b1, bit(bank, j + r2)), pw.v[j]);
            } else {
                acc = acc + MulF(Xor2F(b0, b1), pw.v[j]);
            }
        }
        return acc;
    };

    // 1. Booleanity of 8x32 bit banks and 5x3 carry bits (gated by sel_active -> deg 3).
    for (uint32_t bank = 0; bank < 8; ++bank)
        for (uint32_t i = 0; i < 32; ++i) { const F& x = bit(bank, i); emit(sel_active * x * (x - one)); }
    for (uint32_t i = 0; i < 15; ++i) { const F& x = cur_289[16 + 256 + 2 + i]; emit(sel_active * x * (x - one)); }

    // 2. Recomposition of a,b,c,e,f,g and wm2,wm15.
    const uint32_t wmap[6] = {0, 1, 2, 4, 5, 6};
    for (uint32_t b = 0; b < 6; ++b) emit(sel_active * (cur_289[wmap[b]] - recomp(b)));
    emit(sel_sched * (w_m2 - recomp(6)));
    emit(sel_sched * (w_m15 - recomp(7)));

    // 3. T1 = h + Sigma1(e) + Ch(e,f,g) + K + W (deg 3 -> * sel_active = deg 4).
    const F sig1 = xor3Rot(3, 6, 11, 25, false);
    F ch{};
    for (uint32_t j = 0; j < 32; ++j) {
        const F& e = bit(3, j);
        ch = ch + MulF(e * bit(4, j) + (one - e) * bit(5, j), pw.v[j]);
    }
    const F& t1 = cur_289[16 + 256];
    const F& t2 = cur_289[16 + 256 + 1];
    emit(sel_active * (cur_289[7] + sig1 + ch + k_ctrl + w_cur - t1 - MulF(carry(0), two32)));

    // 4. T2 = Sigma0(a) + Maj(a,b,c) (deg 3 -> * sel_active = deg 4).
    const F sig0 = xor3Rot(0, 2, 13, 22, false);
    F maj{};
    for (uint32_t j = 0; j < 32; ++j) {
        const F& a = bit(0, j), &b = bit(1, j), &c = bit(2, j);
        maj = maj + MulF(a * b + a * c + b * c - MulF(a * b * c, Fp(2)), pw.v[j]);
    }
    emit(sel_active * (sig0 + maj - t2 - MulF(carry(1), two32)));

    // 5. Round state updates + shifts.
    emit(sel_active * (t1 + t2 - cur_289[8 + 0] - MulF(carry(2), two32)));
    emit(sel_active * (cur_289[3] + t1 - cur_289[8 + 4] - MulF(carry(3), two32)));
    emit(sel_active * (cur_289[8 + 1] - cur_289[0]));
    emit(sel_active * (cur_289[8 + 2] - cur_289[1]));
    emit(sel_active * (cur_289[8 + 3] - cur_289[2]));
    emit(sel_active * (cur_289[8 + 5] - cur_289[4]));
    emit(sel_active * (cur_289[8 + 6] - cur_289[5]));
    emit(sel_active * (cur_289[8 + 7] - cur_289[6]));

    // 6. Message schedule (t >= 16, deg 4).
    const F s1 = xor3Rot(6, 17, 19, 10, true);
    const F s0 = xor3Rot(7, 7, 18, 3, true);
    emit(sel_sched * (s1 + w_m7 + s0 + w_m16 - w_cur - MulF(carry(4), two32)));

    // 7. Chain rounds (t < 63).
    for (uint32_t w = 0; w < 8; ++w) emit(sel_notlast * (nxt_8[w] - cur_289[8 + w]));
}

// ============================================================================
// Band R: RIPEMD-160 1-row-per-round constraint emitter (template over Fp/Fp2,
// mirrors ripemd160_air.cpp verbatim; max degree = 4).
// ============================================================================
template <typename F>
inline F RipeFBit(unsigned group, const F& b, const F& c, const F& d)
{
    const F one = FromFp(Fp::One(), static_cast<F*>(nullptr));
    switch (group) {
    case 0: return Xor3F(b, c, d);
    case 1: return b * c + (one - b) * d;
    case 2: { const F orv = b + (one - c) - b * (one - c); return Xor2F(orv, d); }
    case 3: return d * b + (one - d) * c;
    default: { const F orv = c + (one - d) - c * (one - d); return Xor2F(b, orv); }
    }
}

template <typename F, typename Emit>
void EmitRipemd160Row(const F* cur, const F* nxt,
                      const F& selR, const F& selC, const F& kl, const F& kr,
                      const F* selGrp, const F* selXL, const F* selXR,
                      const F* selRotL, const F* selRotR, Emit&& emit)
{
    static constexpr uint8_t kShifts[10] = {5, 6, 7, 8, 9, 11, 12, 13, 14, 15};
    static constexpr uint32_t kRipeIv[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    const Pow2Tab& pw = P2();
    const F one = FromFp(Fp::One(), static_cast<F*>(nullptr));
    const F two = FromFp(Fp(2), static_cast<F*>(nullptr));
    const F three = FromFp(Fp(3), static_cast<F*>(nullptr));
    const Fp two32 = pw.v[32];

    for (uint32_t w = 0; w < 16; ++w) emit(selR * (nxt[270 + w] - cur[270 + w]));
    for (int line = 0; line < 2; ++line) {
        const uint32_t base = (line == 0) ? 0u : 135u;
        const F& K = (line == 0) ? kl : kr;
        const F* selX = (line == 0) ? selXL : selXR;
        const F* selRot = (line == 0) ? selRotL : selRotR;
        for (uint32_t bb : {5u, 37u, 69u, 101u})
            for (uint32_t j = 0; j < 32; ++j) { const F& x = cur[base + bb + j]; emit(selR * x * (x - one)); }
        {
            const F& c1 = cur[base + 133];
            const F& b0 = cur[296 + line * 2 + 0];
            const F& b1 = cur[296 + line * 2 + 1];
            emit(selR * b0 * (b0 - one));
            emit(selR * b1 * (b1 - one));
            emit(selR * (c1 - b0 - MulF(b1, Fp(2))));
            (void)two; (void)three;
            const F& c2 = cur[base + 134];
            emit(selR * c2 * (c2 - one));
        }
        auto recomp = [&](uint32_t bb) {
            F acc{}; for (uint32_t j = 0; j < 32; ++j) acc = acc + MulF(cur[base + bb + j], pw.v[j]); return acc;
        };
        auto rotl = [&](uint32_t bb, unsigned s) {
            F acc{}; for (uint32_t j = 0; j < 32; ++j) acc = acc + MulF(cur[base + bb + ((j + 32 - s) & 31)], pw.v[j]); return acc;
        };
        emit(selR * (cur[base + 1] - recomp(5)));
        emit(selR * (cur[base + 2] - recomp(37)));
        emit(selR * (cur[base + 3] - recomp(69)));

        F Fw{};
        for (uint32_t g = 0; g < 5; ++g) {
            const unsigned fgrp = (line == 0) ? g : (4u - g);
            F wg{};
            for (uint32_t j = 0; j < 32; ++j)
                wg = wg + MulF(RipeFBit(fgrp, cur[base + 5 + j], cur[base + 37 + j], cur[base + 69 + j]), pw.v[j]);
            Fw = Fw + selGrp[g] * wg;
        }
        F Xw{};
        for (uint32_t m = 0; m < 16; ++m) Xw = Xw + selX[m] * cur[270 + m];
        emit(selR * (cur[base + 0] + K - recomp(101) - MulF(cur[base + 133], two32)) + Fw + Xw);

        F ROT{};
        for (uint32_t si = 0; si < 10; ++si) ROT = ROT + selRot[si] * rotl(101, kShifts[si]);
        emit(ROT + selR * (cur[base + 4] - nxt[base + 1] - MulF(cur[base + 134], two32)));
        emit(selR * (nxt[base + 0] - cur[base + 4]));
        emit(selR * (nxt[base + 2] - cur[base + 1]));
        emit(selR * (nxt[base + 3] - rotl(37, 10)));
        emit(selR * (nxt[base + 4] - cur[base + 3]));
    }
    struct Comb { uint32_t iv, l, r; };
    const Comb cmb[5] = {{1, 2, 138}, {2, 3, 139}, {3, 4, 135}, {4, 0, 136}, {0, 1, 137}};
    for (uint32_t d = 0; d < 5; ++d) {
        const F& cc = cur[291 + d];
        emit(selC * cc * (cc - one) * (cc - two)); // deg 4!
        emit(selC * (FromFp(Fp(kRipeIv[cmb[d].iv]), static_cast<F*>(nullptr)) +
                     cur[cmb[d].l] + cur[cmb[d].r] - cur[286 + d] - MulF(cc, two32)));
    }
}

// ============================================================================
// Band H: Narrow 2-row-per-round SHA-512 constraint emitter (template over Fp/Fp2,
// max degree = 4).
// ============================================================================
template <typename F, typename Emit>
void EmitSha512Row(const F* cur, const F* nxt,
                   uint32_t c_is, uint32_t c_os, uint32_t c_w, uint32_t c_t2,
                   uint32_t c_s0, uint32_t c_carry, uint32_t c_hin, uint32_t c_inner, uint32_t c_bits,
                   const F& selE, const F& selO, const F& selSchedE, const F& selSched, const F& selNL, const F& selFF,
                   const F& klo, const F& khi, Emit&& emit)
{
    const Pow2Tab& pw = P2();
    const F one = FromFp(Fp::One(), static_cast<F*>(nullptr));
    const Fp two32 = pw.v[32];
    const F selEO = selE + selO;

    // 1. Booleanity of 4x64 bit banks on even/odd rows and on the feed-forward row, where
    //    the banks hold output words 0..3 (deg 3).
    const F selAny = selEO + selFF;
    for (uint32_t i = 0; i < 256; ++i) { const F& x = cur[c_bits + i]; emit(selAny * x * (x - one)); }
    // Booleanity of 16 carry bits on even/odd/ff rows (deg 3).
    for (uint32_t i = 0; i < 16; ++i) { const F& x = cur[c_carry + i]; emit(selAny * x * (x - one)); }

    auto bit = [&](uint32_t bank, uint32_t i) -> const F& { return cur[c_bits + bank * 64 + i]; };
    auto recomp = [&](uint32_t bank, uint32_t half) -> F {
        F acc{};
        for (uint32_t j = 0; j < 32; ++j) acc = acc + MulF(bit(bank, half * 32 + j), pw.v[j]);
        return acc;
    };
    auto xor3Rot64 = [&](uint32_t bank, uint32_t half, uint32_t r0, uint32_t r1, uint32_t r2, bool shr2) -> F {
        F acc{};
        for (uint32_t j = 0; j < 32; ++j) {
            const uint32_t i = half * 32 + j;
            const F& b0 = bit(bank, (i + r0) & 63);
            const F& b1 = bit(bank, (i + r1) & 63);
            if (!shr2) acc = acc + MulF(Xor3F(b0, b1, bit(bank, (i + r2) & 63)), pw.v[j]);
            else if (i + r2 < 64) acc = acc + MulF(Xor3F(b0, b1, bit(bank, i + r2)), pw.v[j]);
            else acc = acc + MulF(Xor2F(b0, b1), pw.v[j]);
        }
        return acc;
    };

    // ---- EVEN row: banks = (a, b, c, W[t-15]) -> T2, S0; hold IS, W, HIN, INNER, T2, S0 to odd row. ----
    for (uint32_t h = 0; h < 2; ++h) {
        emit(selE * (cur[c_is + 0 * 2 + h] - recomp(0, h)));
        emit(selE * (cur[c_is + 1 * 2 + h] - recomp(1, h)));
        emit(selE * (cur[c_is + 2 * 2 + h] - recomp(2, h)));
        emit(selSchedE * (cur[c_w + 15 * 2 + h] - recomp(3, h)));
    }
    {
        const F sig0_lo = xor3Rot64(0, 0, 28, 34, 39, false);
        const F sig0_hi = xor3Rot64(0, 1, 28, 34, 39, false);
        F maj_lo{}, maj_hi{};
        for (uint32_t j = 0; j < 32; ++j) {
            const F &a0 = bit(0, j), &b0 = bit(1, j), &c0 = bit(2, j);
            maj_lo = maj_lo + MulF(a0 * b0 + a0 * c0 + b0 * c0 - MulF(a0 * b0 * c0, Fp(2)), pw.v[j]);
            const F &a1 = bit(0, 32 + j), &b1 = bit(1, 32 + j), &c1 = bit(2, 32 + j);
            maj_hi = maj_hi + MulF(a1 * b1 + a1 * c1 + b1 * c1 - MulF(a1 * b1 * c1, Fp(2)), pw.v[j]);
        }
        const F& ct2_lo = cur[c_carry + 0];
        const F& ct2_hi = cur[c_carry + 1];
        emit(selE * (sig0_lo + maj_lo - cur[c_t2 + 0] - MulF(ct2_lo, two32)));
        emit(selE * (sig0_hi + maj_hi + ct2_lo - cur[c_t2 + 1] - MulF(ct2_hi, two32)));
        emit(selSchedE * (xor3Rot64(3, 0, 1, 8, 7, true) - cur[c_s0 + 0]));
        emit(selSchedE * (xor3Rot64(3, 1, 1, 8, 7, true) - cur[c_s0 + 1]));
    }
    // Hold across even -> odd row.
    for (uint32_t i = 0; i < 16; ++i) emit(selE * (nxt[c_is + i] - cur[c_is + i]));
    for (uint32_t i = 0; i < 34; ++i) emit(selE * (nxt[c_w + i] - cur[c_w + i]));
    for (uint32_t i = 0; i < 16; ++i) emit(selE * (nxt[c_hin + i] - cur[c_hin + i]));
    for (uint32_t i = 0; i < 16; ++i) emit(selE * (nxt[c_inner + i] - cur[c_inner + i]));
    for (uint32_t i = 0; i < 2; ++i) emit(selE * (nxt[c_t2 + i] - cur[c_t2 + i]));
    for (uint32_t i = 0; i < 2; ++i) emit(selE * (nxt[c_s0 + i] - cur[c_s0 + i]));

    // ---- ODD row: banks = (e, f, g, W[t-2]) -> T1, OS, schedule W[t]. ----
    for (uint32_t h = 0; h < 2; ++h) {
        emit(selO * (cur[c_is + 4 * 2 + h] - recomp(0, h)));
        emit(selO * (cur[c_is + 5 * 2 + h] - recomp(1, h)));
        emit(selO * (cur[c_is + 6 * 2 + h] - recomp(2, h)));
        emit(selSched * (cur[c_w + 2 * 2 + h] - recomp(3, h)));
    }
    {
        const F sig1_lo = xor3Rot64(0, 0, 14, 18, 41, false);
        const F sig1_hi = xor3Rot64(0, 1, 14, 18, 41, false);
        F ch_lo{}, ch_hi{};
        for (uint32_t j = 0; j < 32; ++j) {
            const F& e0 = bit(0, j);
            ch_lo = ch_lo + MulF(e0 * bit(1, j) + (one - e0) * bit(2, j), pw.v[j]);
            const F& e1 = bit(0, 32 + j);
            ch_hi = ch_hi + MulF(e1 * bit(1, 32 + j) + (one - e1) * bit(2, 32 + j), pw.v[j]);
        }
        // Carry layout on odd row:
        //   0..2: c_t1_lo (3 bits, 0..7); 3..5: c_t1_hi (3 bits);
        //   6: c_a_lo; 7: c_a_hi; 8: c_e_lo; 9: c_e_hi;
        //   10..11: c_w_lo (2 bits, 0..3); 12..13: c_w_hi (2 bits);
        //   16: t1_lo; 17: t1_hi.
        const F ct1_lo = cur[c_carry + 0] + MulF(cur[c_carry + 1], Fp(2)) + MulF(cur[c_carry + 2], Fp(4));
        const F ct1_hi = cur[c_carry + 3] + MulF(cur[c_carry + 4], Fp(2)) + MulF(cur[c_carry + 5], Fp(4));
        const F& t1_lo = cur[c_carry + 16];
        const F& t1_hi = cur[c_carry + 17];
        emit(selO * (cur[c_is + 7 * 2 + 0] + sig1_lo + ch_lo + klo + cur[c_w + 0] - t1_lo - MulF(ct1_lo, two32)));
        emit(selO * (cur[c_is + 7 * 2 + 1] + sig1_hi + ch_hi + khi + cur[c_w + 1] + ct1_lo - t1_hi - MulF(ct1_hi, two32)));

        emit(selO * (t1_lo + cur[c_t2 + 0] - cur[c_os + 0] - MulF(cur[c_carry + 6], two32)));
        emit(selO * (t1_hi + cur[c_t2 + 1] + cur[c_carry + 6] - cur[c_os + 1] - MulF(cur[c_carry + 7], two32)));
        emit(selO * (cur[c_is + 3 * 2 + 0] + t1_lo - cur[c_os + 4 * 2 + 0] - MulF(cur[c_carry + 8], two32)));
        emit(selO * (cur[c_is + 3 * 2 + 1] + t1_hi + cur[c_carry + 8] - cur[c_os + 4 * 2 + 1] - MulF(cur[c_carry + 9], two32)));

        for (uint32_t h = 0; h < 2; ++h) {
            emit(selO * (cur[c_os + 1 * 2 + h] - cur[c_is + 0 * 2 + h]));
            emit(selO * (cur[c_os + 2 * 2 + h] - cur[c_is + 1 * 2 + h]));
            emit(selO * (cur[c_os + 3 * 2 + h] - cur[c_is + 2 * 2 + h]));
            emit(selO * (cur[c_os + 5 * 2 + h] - cur[c_is + 4 * 2 + h]));
            emit(selO * (cur[c_os + 6 * 2 + h] - cur[c_is + 5 * 2 + h]));
            emit(selO * (cur[c_os + 7 * 2 + h] - cur[c_is + 6 * 2 + h]));
        }
        // Schedule (t >= 16).
        const F cw_lo = cur[c_carry + 10] + MulF(cur[c_carry + 11], Fp(2));
        const F cw_hi = cur[c_carry + 12] + MulF(cur[c_carry + 13], Fp(2));
        const F s1_lo = xor3Rot64(3, 0, 19, 61, 6, true);
        const F s1_hi = xor3Rot64(3, 1, 19, 61, 6, true);
        emit(selSched * (s1_lo + cur[c_w + 7 * 2 + 0] + cur[c_s0 + 0] + cur[c_w + 16 * 2 + 0] - cur[c_w + 0] - MulF(cw_lo, two32)));
        emit(selSched * (s1_hi + cur[c_w + 7 * 2 + 1] + cur[c_s0 + 1] + cur[c_w + 16 * 2 + 1] + cw_lo - cur[c_w + 1] - MulF(cw_hi, two32)));
    }
    // Odd -> next row (always copy OS -> nxt.IS, HIN -> nxt.HIN, INNER -> nxt.INNER; shift W_SR on selNL).
    for (uint32_t i = 0; i < 16; ++i) emit(selO * (nxt[c_is + i] - cur[c_os + i]));
    for (uint32_t i = 0; i < 16; ++i) emit(selO * (nxt[c_hin + i] - cur[c_hin + i]));
    for (uint32_t i = 0; i < 16; ++i) emit(selO * (nxt[c_inner + i] - cur[c_inner + i]));
    for (uint32_t j = 1; j < 17; ++j)
        for (uint32_t h = 0; h < 2; ++h)
            emit(selNL * (nxt[c_w + j * 2 + h] - cur[c_w + (j - 1) * 2 + h]));

    // ---- FF row (row 160): OS[w] = HIN[w] + IS[w] (mod 2^64) ----
    for (uint32_t w = 0; w < 8; ++w) {
        const F& clo = cur[c_carry + 2 * w];
        const F& chi = cur[c_carry + 2 * w + 1];
        emit(selFF * (cur[c_hin + 2 * w] + cur[c_is + 2 * w] - cur[c_os + 2 * w] - MulF(clo, two32)));
        emit(selFF * (cur[c_hin + 2 * w + 1] + cur[c_is + 2 * w + 1] + clo - cur[c_os + 2 * w + 1] - MulF(chi, two32)));
    }
    // The two equations above fix each output limb only up to the carry
    // bit beside it: the same 64-bit word can be written with a limb off by 2^32. A
    // consumer that reads a limb as a field element (the Poseidon band reads output words
    // 0..3 of HKDF-Expand that way) would then see a second input for one seed. Output
    // words 0..3 are therefore written in the four bit banks on this row, which are free
    // here, so that each of their limbs is a number below 2^32 and has one encoding. Words
    // 4..7 are not decomposed here: every consumer of those decomposes them itself (as an
    // HMAC key, or as e, f, g of the next block) or uses them only modulo 2^64 (h).
    for (uint32_t w = 0; w < 4; ++w)
        for (uint32_t h = 0; h < 2; ++h)
            emit(selFF * (cur[c_os + 2 * w + h] - recomp(w, h)));
}

// ============================================================================
// Band E: Narrow 1-bit fixed-base Alg-7 k*G + readout constraint emitter
// (template over Fp/Fp2, max degree = 4).
// ============================================================================
template <typename F, typename Emit>
void EmitAlg7Row(const F* cur, const F* nxt,
                 uint32_t c_bank0, uint32_t c_bit, uint32_t c_sbl,
                 uint32_t c_q, uint32_t c_c, uint32_t c_bytes,
                 const F* sel_ch18, const F* sel_ro3,
                 const F& sel_bf, const F& sel_bq, const F& sel_bc0, const F& sel_bc1,
                 const F& sel_bit_init, const F& sel_step_next, const F& sel_hold,
                 const F* gx16, const F* gy16, const F* sbl_w16,
                 const int64_t p_limbs[16], const int64_t ofsp[33],
                 Emit&& emit)
{
    const F one = FromFp(Fp::One(), static_cast<F*>(nullptr));
    const Fp p8(256), p16(65536), cofs(uint64_t{1} << 23);
    const F F_cofs = FromFp(cofs, static_cast<F*>(nullptr));
    const F& bit = cur[c_bit];

    // 1. Booleanity of bit on bit_init rows (deg 3).
    emit(sel_bit_init * bit * (bit - one));

    // 2. Helper to evaluate a bank limb (including virtual Q = bit?(Gx,Gy,1):(0,1,0)).
    auto bankLimb = [&](int bank, int l) -> F {
        if (bank == U_BANK_ONE) return (l == 0) ? one : F{};
        if (bank == U_BANK_QX) return bit * gx16[l];
        if (bank == U_BANK_QY) return bit * gy16[l] + ((l == 0) ? (one - bit) : F{});
        if (bank == U_BANK_QZ) return (l == 0) ? bit : F{};
        return cur[c_bank0 + static_cast<uint32_t>(bank) * 16 + static_cast<uint32_t>(l)];
    };

    // 3. Emit the 33-position mod-p carry-chain relation for a weighted chain (sel * eq == 0).
    //    To keep total degree <= 4 when A*B has degree 3 (chains 0..5), we combine all 18+3
    //    chains into ONE shared 33-position accumulator using the disjoint binary selectors
    //    sel_ch18[0..17] and sel_ro3[0..2]!
    //    NOTE: Since sel_ch18[c] and sel_ro3[r] are mutually exclusive (at most ONE is 1 per row),
    //    the sum over c of sel_ch18[c] * (A_c*B_c - fresh_c) equals the active chain's term!
    F sel_any_chain{};
    for (int c = 0; c < 18; ++c) sel_any_chain = sel_any_chain + sel_ch18[c];
    for (int r = 0; r < 3; ++r) sel_any_chain = sel_any_chain + sel_ro3[r];

    // Compute active (A*B - fresh) weighted by each chain's selector.
    F t_acc[33]{};
    const auto& chains = Alg7Chains();
    for (int ch = 0; ch < 18; ++ch) {
        const F& sc = sel_ch18[ch];
        F a[16]{}, b[16]{};
        for (const auto& tm : chains[ch].A) {
            const Fp cf(static_cast<uint64_t>(tm.coeff < 0 ? -tm.coeff : tm.coeff));
            for (int i = 0; i < 16; ++i) {
                const F v = MulF(bankLimb(tm.bank, i), cf);
                a[i] = (tm.coeff < 0) ? (a[i] - v) : (a[i] + v);
            }
        }
        for (const auto& tm : chains[ch].B) {
            const Fp cf(static_cast<uint64_t>(tm.coeff < 0 ? -tm.coeff : tm.coeff));
            for (int j = 0; j < 16; ++j) {
                const F v = MulF(bankLimb(tm.bank, j), cf);
                b[j] = (tm.coeff < 0) ? (b[j] - v) : (b[j] + v);
            }
        }
        // Notice: sc * a[i] has deg 2, times b[j] (deg 1 or 2) = deg 3 or 4!
        for (int i = 0; i < 16; ++i) {
            const F sai = sc * a[i];
            for (int j = 0; j < 16; ++j) t_acc[i + j] = t_acc[i + j] + sai * b[j];
        }
        const uint32_t out_off = c_bank0 + static_cast<uint32_t>(chains[ch].out) * 16;
        for (int k = 0; k < 16; ++k) t_acc[k] = t_acc[k] - sc * nxt[out_off + k];
    }
    // Readout chains:
    //   ro 0: AZ(2) * AZinv(6) == 1
    //   ro 1: AX(0) * AZinv(6) == Rx(7)
    //   ro 2: AY(1) * AZinv(6) == Ry(8)
    const int ro_a[3] = {2, 0, 1};
    const int ro_out[3] = {-1, 7, 8};
    for (int r = 0; r < 3; ++r) {
        const F& sr = sel_ro3[r];
        const uint32_t a_off = c_bank0 + static_cast<uint32_t>(ro_a[r]) * 16;
        const uint32_t b_off = c_bank0 + 6u * 16; // AZinv in bank 6
        for (int i = 0; i < 16; ++i) {
            const F sai = sr * cur[a_off + i];
            for (int j = 0; j < 16; ++j) t_acc[i + j] = t_acc[i + j] + sai * cur[b_off + j];
        }
        if (ro_out[r] < 0) {
            t_acc[0] = t_acc[0] - sr; // == 1
        } else {
            const uint32_t out_off = c_bank0 + static_cast<uint32_t>(ro_out[r]) * 16;
            for (int k = 0; k < 16; ++k) t_acc[k] = t_acc[k] - sr * nxt[out_off + k];
        }
    }

    // Subtract q*p and add carries (all multiplied by sel_any_chain, deg <= 2).
    for (int k = 0; k < 33; ++k) {
        F sp = t_acc[k] + MulF(sel_any_chain, Fp(static_cast<uint64_t>(ofsp[k])));
        for (int i = 0; i < 17; ++i) {
            const int j = k - i;
            if (j >= 0 && j < 16) sp = sp - sel_any_chain * MulF(cur[c_q + i], Fp(static_cast<uint64_t>(p_limbs[j])));
        }
        if (k > 0) sp = sp + sel_any_chain * (cur[c_c + k - 1] - F_cofs);
        if (k < 32) sp = sp - sel_any_chain * MulF(cur[c_c + k] - F_cofs, p16);
        emit(sp);
    }

    // 4. Byte-split recomposition for LogUp [0..255]:
    //    sub-row 0 (sel_bf): E_BYTES[0..31] == active fresh bank (or AZinv on ro0), E_BYTES[32] == 16*q'[16]
    {
        F fresh_l[16]{};
        for (int ch = 0; ch < 18; ++ch) {
            const uint32_t out_off = c_bank0 + static_cast<uint32_t>(chains[ch].out) * 16;
            for (int l = 0; l < 16; ++l) fresh_l[l] = fresh_l[l] + sel_ch18[ch] * nxt[out_off + l];
        }
        // ro0 checks AZinv(bank 6); ro1 checks nxt[Rx(7)]; ro2 checks nxt[Ry(8)].
        for (int l = 0; l < 16; ++l) {
            fresh_l[l] = fresh_l[l] + sel_ro3[0] * cur[c_bank0 + 6 * 16 + l]
                                    + sel_ro3[1] * nxt[c_bank0 + 7 * 16 + l]
                                    + sel_ro3[2] * nxt[c_bank0 + 8 * 16 + l];
            emit(fresh_l[l] - sel_bf * (cur[c_bytes + 2 * l] + MulF(cur[c_bytes + 2 * l + 1], p8)));
        }
        emit(sel_bf * (cur[c_bytes + 32] - MulF(cur[c_q + 16], Fp(16))));
    }
    // sub-row 1 (sel_bq): E_BYTES[0..31] == q'[0..15], E_BYTES[32] == q'[16]
    for (int l = 0; l < 16; ++l)
        emit(sel_bq * (cur[c_q + l] - (cur[c_bytes + 2 * l] + MulF(cur[c_bytes + 2 * l + 1], p8))));
    emit(sel_bq * (cur[c_q + 16] - cur[c_bytes + 32]));
    // sub-row 2 (sel_bc0): E_BYTES[0..47] == c[0..15] (3 bytes each)
    for (int k = 0; k < 16; ++k)
        emit(sel_bc0 * (cur[c_c + k] - (cur[c_bytes + 3 * k] + MulF(cur[c_bytes + 3 * k + 1], p8) + MulF(cur[c_bytes + 3 * k + 2], p16))));
    // sub-row 3 (sel_bc1): E_BYTES[0..47] == c[16..31] (3 bytes each)
    for (int k = 0; k < 16; ++k)
        emit(sel_bc1 * (cur[c_c + 16 + k] - (cur[c_bytes + 3 * k] + MulF(cur[c_bytes + 3 * k + 1], p8) + MulF(cur[c_bytes + 3 * k + 2], p16))));

    // 5. Hold non-written banks, q', c, bit, SBL across sub-rows and chains.
    //    On sub-row 0 (sel_bf): every bank EXCEPT the written out bank is held to nxt.
    //    On sub-rows 1,2 (sel_bq + sel_bc0): ALL 14 banks + q' + c are held to nxt.
    //    On sub-row 3 (sel_bc1): ALL 14 banks are held to nxt (unless sel_step_next copies nax,nay,naz -> AX,AY,AZ).
    const F sel_hold_qc = sel_bf + sel_bq + sel_bc0;
    for (int i = 0; i < 17; ++i) emit(sel_hold_qc * (nxt[c_q + i] - cur[c_q + i]));
    for (int i = 0; i < 32; ++i) emit(sel_hold_qc * (nxt[c_c + i] - cur[c_c + i]));

    // Hold bit & SBL across all rows within a step (sel_hold == 1 on rows 0..70 of each 72-row step).
    emit(sel_hold * (nxt[c_bit] - cur[c_bit]));
    for (int l = 0; l < 16; ++l) emit(sel_hold * (nxt[c_sbl + l] - cur[c_sbl + l]));
    // On step_next (row 71 of each 72-row step): copy nax(3)->AX(0), nay(4)->AY(1), naz(5)->AZ(2),
    // and accumulate SBL[l] += sbl_w16[l] * bit!
    for (int l = 0; l < 16; ++l) {
        emit(sel_step_next * (nxt[c_bank0 + 0 * 16 + l] - cur[c_bank0 + 3 * 16 + l]));
        emit(sel_step_next * (nxt[c_bank0 + 1 * 16 + l] - cur[c_bank0 + 4 * 16 + l]));
        emit(sel_step_next * (nxt[c_bank0 + 2 * 16 + l] - cur[c_bank0 + 5 * 16 + l]));
        emit(sel_step_next * (nxt[c_sbl + l] - cur[c_sbl + l] - sbl_w16[l] * bit));
    }
    // Hold banks on non-step-next rows (excluding the single bank written on sel_bf).
    const F sel_all_banks_hold = sel_bq + sel_bc0 + (sel_bc1 - sel_step_next);
    for (int b = 0; b < 14; ++b) {
        F is_written{};
        for (int ch = 0; ch < 18; ++ch) if (chains[ch].out == b) is_written = is_written + sel_ch18[ch];
        if (b == 7) is_written = is_written + sel_ro3[1];
        if (b == 8) is_written = is_written + sel_ro3[2];
        const F hold_b = sel_all_banks_hold + (sel_bf - is_written);
        for (int l = 0; l < 16; ++l)
            emit(hold_b * (nxt[c_bank0 + b * 16 + l] - cur[c_bank0 + b * 16 + l]));
    }
}

} // namespace QSAVE::seedproof::unified::detail

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_UNIFIED_BANDS_INL_H
