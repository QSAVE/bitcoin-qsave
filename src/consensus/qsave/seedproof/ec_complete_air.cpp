// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE complete-formula secp256k1 k*G + cost projection.
// See ec_complete_air.h. The field arithmetic (U256, mod-p256 add/sub/mul/inv,
// the generator) is reused from secp_air — libsecp256k1 remains the
// independent ground truth the tests lock against.

#include <consensus/qsave/seedproof/ec_complete_air.h>

#include <consensus/qsave/seedproof/statement.h>
#include <consensus/qsave/stark/merkle.h>
#include <consensus/qsave/stark/ntt.h>
#include <consensus/qsave/stark/transcript.h>

#include <crypto/hmac_sha512.h>
#include <crypto/sha512.h>
#include <support/cleanse.h>

#include <algorithm>
#include <cstring>
#include <functional>
#include <thread>
#include <vector>

namespace QSAVE::seedproof::eccomplete {

using secpspike::AddModP;
using secpspike::InvModP;
using secpspike::MulModP;
using secpspike::SecpGenerator;
using secpspike::SubModP;
using secpspike::U256;

namespace {
//! secp256k1: a = 0, b = 7, so b3 = 3*b = 21.
const U256 kB3{{21, 0, 0, 0}};
const U256 kZero{{0, 0, 0, 0}};
const U256 kOne{{1, 0, 0, 0}};
} // namespace

ProjPoint ProjInfinity() { return ProjPoint{kZero, kOne, kZero}; }

ProjPoint ToProjective(const AffinePoint& a) { return ProjPoint{a.x, a.y, kOne}; }

bool IsInfinity(const ProjPoint& p) { return p.Z == kZero; }

bool ToAffine(const ProjPoint& p, AffinePoint& out)
{
    if (IsInfinity(p)) return false;
    const U256 zinv = InvModP(p.Z);
    out.x = MulModP(p.X, zinv);
    out.y = MulModP(p.Y, zinv);
    return true;
}

// Renes-Costello-Batina 2016, Algorithm 7 (complete addition, a = 0). Straight
// line, no branches, correct for ALL inputs (P=Q, P=-Q -> O, P=O, Q=O, ±G).
ProjPoint CompleteAdd(const ProjPoint& p, const ProjPoint& q)
{
    const U256 &X1 = p.X, &Y1 = p.Y, &Z1 = p.Z;
    const U256 &X2 = q.X, &Y2 = q.Y, &Z2 = q.Z;
    U256 t0 = MulModP(X1, X2);          //  1
    U256 t1 = MulModP(Y1, Y2);          //  2
    U256 t2 = MulModP(Z1, Z2);          //  3
    U256 t3 = AddModP(X1, Y1);          //  4
    U256 t4 = AddModP(X2, Y2);          //  5
    t3 = MulModP(t3, t4);               //  6
    t4 = AddModP(t0, t1);               //  7
    t3 = SubModP(t3, t4);               //  8
    t4 = AddModP(Y1, Z1);               //  9
    U256 X3 = AddModP(Y2, Z2);          // 10
    t4 = MulModP(t4, X3);               // 11
    X3 = AddModP(t1, t2);               // 12
    t4 = SubModP(t4, X3);               // 13
    X3 = AddModP(X1, Z1);               // 14
    U256 Y3 = AddModP(X2, Z2);          // 15
    X3 = MulModP(X3, Y3);               // 16
    Y3 = AddModP(t0, t2);               // 17
    Y3 = SubModP(X3, Y3);               // 18
    X3 = AddModP(t0, t0);               // 19
    t0 = AddModP(X3, t0);               // 20
    t2 = MulModP(kB3, t2);              // 21 (× b3)
    U256 Z3 = AddModP(t1, t2);          // 22
    t1 = SubModP(t1, t2);               // 23
    Y3 = MulModP(kB3, Y3);              // 24 (× b3)
    X3 = MulModP(t4, Y3);               // 25
    t2 = MulModP(t3, t1);               // 26
    X3 = SubModP(t2, X3);               // 27
    Y3 = MulModP(Y3, t0);               // 28
    t1 = MulModP(t1, Z3);               // 29
    Y3 = AddModP(t1, Y3);               // 30
    t0 = MulModP(t0, t3);               // 31
    Z3 = MulModP(Z3, t4);               // 32
    Z3 = AddModP(Z3, t0);               // 33
    return ProjPoint{X3, Y3, Z3};
}

// Renes-Costello-Batina 2016, Algorithm 9 (complete doubling, a = 0). No
// branches, correct for ALL inputs including O.
ProjPoint CompleteDouble(const ProjPoint& p)
{
    const U256 &X = p.X, &Y = p.Y, &Z = p.Z;
    U256 t0 = MulModP(Y, Y);            //  1
    U256 Z3 = AddModP(t0, t0);          //  2
    Z3 = AddModP(Z3, Z3);               //  3
    Z3 = AddModP(Z3, Z3);               //  4
    U256 t1 = MulModP(Y, Z);            //  5
    U256 t2 = MulModP(Z, Z);            //  6
    t2 = MulModP(kB3, t2);              //  7 (× b3)
    U256 X3 = MulModP(t2, Z3);          //  8
    U256 Y3 = AddModP(t0, t2);          //  9
    Z3 = MulModP(t1, Z3);               // 10
    t1 = AddModP(t2, t2);               // 11
    t2 = AddModP(t1, t2);               // 12
    t0 = SubModP(t0, t2);               // 13
    Y3 = MulModP(t0, Y3);               // 14
    Y3 = AddModP(X3, Y3);               // 15
    t1 = MulModP(X, Y);                 // 16
    X3 = MulModP(t0, t1);               // 17
    X3 = AddModP(X3, X3);               // 18
    return ProjPoint{X3, Y3, Z3};
}

bool ProjEqual(const ProjPoint& a, const ProjPoint& b)
{
    // Compare as projective classes: X1*Z2 == X2*Z1 and Y1*Z2 == Y2*Z1.
    const bool xeq = MulModP(a.X, b.Z) == MulModP(b.X, a.Z);
    const bool yeq = MulModP(a.Y, b.Z) == MulModP(b.Y, a.Z);
    return xeq && yeq;
}

bool ScalarMulG(std::span<const unsigned char> k32, AffinePoint& out)
{
    if (k32.size() != 32) return false;
    const ProjPoint G = ToProjective(SecpGenerator());
    ProjPoint acc = ProjInfinity();
    // MSB-first double-and-add; the complete formulas make every step (incl. the
    // acc==O start and every ±G intermediate) valid and branchless.
    for (uint32_t byte = 0; byte < 32; ++byte) {
        for (int bit = 7; bit >= 0; --bit) {
            acc = CompleteDouble(acc);
            // Always-add form: add Q = (bit ? G : O); complete-add of O is a no-op.
            const bool set = ((k32[byte] >> bit) & 1) != 0;
            const ProjPoint addend = set ? G : ProjInfinity();
            acc = CompleteAdd(acc, addend);
        }
    }
    return ToAffine(acc, out);
}

// ============================================================================
// Segment form: serP + the non-hardened seg-2 reference arithmetic.
// ============================================================================
namespace {
//! secp256k1 group order n, 8 big-endian 32-bit limbs (n[0] = MSB).
constexpr uint32_t N_BE[8] = {0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFEu,
                              0xBAAEDCE6u, 0xAF48A03Bu, 0xBFD25E8Cu, 0xD0364141u};
//! parse a 32-byte BE value into 8 MSB-first 32-bit limbs.
void ToLimbsBE(std::span<const unsigned char> v, uint32_t out[8])
{
    for (int k = 0; k < 8; ++k)
        out[k] = (uint32_t(v[4 * k]) << 24) | (uint32_t(v[4 * k + 1]) << 16) |
                 (uint32_t(v[4 * k + 2]) << 8) | uint32_t(v[4 * k + 3]);
}
//! a < n ? (a as 8 MSB-first limbs)
bool LtN(const uint32_t a[8])
{
    for (int k = 0; k < 8; ++k) { if (a[k] != N_BE[k]) return a[k] < N_BE[k]; }
    return false; // a == n
}
//! child = (a + b) mod n, all 8 MSB-first limbs (a,b < n so a+b < 2n).
void AddModN(const uint32_t a[8], const uint32_t b[8], uint32_t out[8])
{
    uint64_t s[8]; uint64_t carry = 0;
    for (int k = 7; k >= 0; --k) { const uint64_t t = uint64_t(a[k]) + b[k] + carry; s[k] = t & 0xFFFFFFFFu; carry = t >> 32; }
    // if carry or s >= n, subtract n.
    bool ge = carry != 0;
    if (!ge) { ge = true; for (int k = 0; k < 8; ++k) { if (uint32_t(s[k]) != N_BE[k]) { ge = uint32_t(s[k]) > N_BE[k]; break; } } }
    if (ge) { int64_t bor = 0; for (int k = 7; k >= 0; --k) { int64_t d = int64_t(s[k]) - N_BE[k] - bor; bor = (d < 0) ? 1 : 0; s[k] = uint32_t(d + (bor ? (int64_t(1) << 32) : 0)); } }
    for (int k = 0; k < 8; ++k) out[k] = uint32_t(s[k]);
}
} // namespace

std::array<unsigned char, 33> SerpCompressed(const AffinePoint& p)
{
    std::array<unsigned char, 33> out{};
    out[0] = static_cast<unsigned char>(0x02 | (p.y.w[0] & 1)); // parity from Y LSB
    secpspike::U256ToBytesBE(p.x, out.data() + 1);
    return out;
}

bool NonHardenedChild(std::span<const unsigned char> k_par32,
                      std::span<const unsigned char> c_par32,
                      uint32_t index,
                      std::array<unsigned char, 32>& child_priv,
                      std::array<unsigned char, 32>& child_chain)
{
    if (k_par32.size() != 32 || c_par32.size() != 32) return false;
    if (index & 0x80000000u) return false; // non-hardened: index < 2^31
    AffinePoint P;
    if (!ScalarMulG(k_par32, P)) return false; // P = k_par * G
    const std::array<unsigned char, 33> ser = SerpCompressed(P);
    unsigned char msg[37];
    std::memcpy(msg, ser.data(), 33);
    msg[33] = static_cast<unsigned char>(index >> 24);
    msg[34] = static_cast<unsigned char>(index >> 16);
    msg[35] = static_cast<unsigned char>(index >> 8);
    msg[36] = static_cast<unsigned char>(index);
    unsigned char I[64];
    CHMAC_SHA512{c_par32.data(), 32}.Write(msg, sizeof(msg)).Finalize(I);
    uint32_t il[8], kp[8], child[8];
    ToLimbsBE(std::span<const unsigned char>(I, 32), il);
    ToLimbsBE(k_par32, kp);
    if (!LtN(il)) { std::memset(I, 0, sizeof(I)); return false; } // invalid child: I_L >= n
    AddModN(il, kp, child);
    bool zero = true;
    for (int k = 0; k < 8; ++k) if (child[k] != 0) zero = false;
    if (zero) { std::memset(I, 0, sizeof(I)); return false; } // invalid child: == 0
    for (int k = 0; k < 8; ++k) {
        child_priv[4 * k + 0] = static_cast<unsigned char>(child[k] >> 24);
        child_priv[4 * k + 1] = static_cast<unsigned char>(child[k] >> 16);
        child_priv[4 * k + 2] = static_cast<unsigned char>(child[k] >> 8);
        child_priv[4 * k + 3] = static_cast<unsigned char>(child[k]);
    }
    std::memcpy(child_chain.data(), I + 32, 32);
    std::memset(I, 0, sizeof(I));
    return true;
}

// ============================================================================
// Witness layer: C_k commitment + the SBL < n bound.
// ============================================================================

std::array<unsigned char, 32> ComputeCk(std::span<const unsigned char> k32)
{
    // C_k is the AuthorityCommitment construction verbatim, with no blind:
    // C_k = Poseidon(k). The
    // 32-byte scalar packs INJECTIVELY as 8 big-endian 32-bit limbs into the rate
    // lanes 0..7 (each < 2^32 < p), capacity 8..10 = 0, length-domain-sep
    // lane 11 = 8, then the standard round-constant 30-round Poseidon sponge
    // (stark::PoseidonHash). We CALL the shared construction (statement.cpp), never
    // a copy, so ComputeCk(k) is byte-identical to AuthorityCommitment(k) — this is
    // exactly the commitment the post-swap commit_air Poseidon AIR arithmetizes, so
    // the in-circuit gadget reuses that AIR without divergence. Binding is
    // collision-resistance (no blind needed); hiding is redundant here because
    // P = k*G is already the public one-way image of k, so Poseidon(k) leaks nothing
    // beyond P.
    std::array<unsigned char, 32> ck{};
    if (k32.size() != 32) return ck; // fail-closed (zeros) on a malformed scalar
    AuthorityCommitment(k32.data(), ck.data());
    return ck;
}

bool ScalarLtN(std::span<const unsigned char> k32)
{
    if (k32.size() != 32) return false;
    uint32_t a[8];
    ToLimbsBE(k32, a);
    return LtN(a);
}

// ============================================================================
// RCB AIR arithmetization audit — validate that each RCB product, written as an
// secp_air-form non-native chain (A*B - D + OFS*p256 = q'*p256 over 16-bit limbs),
// CLOSES with an in-range quotient and carries. This is the SAME arithmetic secp_air's
// FillChainWitness runs (OFS = 2^258; q' 17 limbs, top < 16; carries |c| < 2^23),
// so a passing audit means the RCB step is realizable in secp_air's STARK-verified
// chain gadget with identical soundness.
// ============================================================================
namespace {

constexpr uint32_t NUM_LIMBS = 16;
constexpr uint32_t CHAIN_POS = 33;
constexpr uint32_t Q_LIMBS = 17;
constexpr uint32_t NUM_CARRIES = 32;
constexpr int64_t CARRY_OFFSET = 1LL << 23;
constexpr uint64_t C_SMALL = 0x1000003D1ULL; // 2^256 - p256

void ToLimbs16(const U256& v, uint16_t out[NUM_LIMBS])
{
    for (uint32_t t = 0; t < NUM_LIMBS; ++t) out[t] = static_cast<uint16_t>((v.w[t / 4] >> (16 * (t % 4))) & 0xFFFF);
}

struct ChainConsts {
    uint16_t p_limbs[NUM_LIMBS];
    uint16_t ofsp[CHAIN_POS]; // (2^258 * p256): positions 16..32 = limbs of 4*p256
    ChainConsts()
    {
        const uint64_t P[4] = {0xFFFFFFFEFFFFFC2FULL, 0xFFFFFFFFFFFFFFFFULL,
                               0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL};
        for (uint32_t t = 0; t < NUM_LIMBS; ++t) p_limbs[t] = static_cast<uint16_t>((P[t / 4] >> (16 * (t % 4))) & 0xFFFF);
        for (uint32_t k = 0; k < CHAIN_POS; ++k) ofsp[k] = 0;
        uint64_t fourp[5] = {0, 0, 0, 0, 0}, carry = 0;
        for (int i = 0; i < 4; ++i) { fourp[i] = (P[i] << 2) | carry; carry = P[i] >> 62; }
        fourp[4] = carry;
        for (uint32_t t = 0; t < 17; ++t) ofsp[16 + t] = static_cast<uint16_t>((fourp[t / 4] >> (16 * (t % 4))) & 0xFFFF);
    }
};
const ChainConsts& CC() { static const ChainConsts c; return c; }

//! Does the chain A*B - D close over the 16-bit-limb gadget with in-range q' and
//! carries? Mirrors secp_air::FillChainWitness. Updates the running maxima.
bool ChainCloses(const uint16_t a[NUM_LIMBS], const uint16_t b[NUM_LIMBS],
                 const uint16_t d[NUM_LIMBS], uint32_t& max_q_top, int64_t& max_abs_carry)
{
    const ChainConsts& C = CC();
    int64_t s[CHAIN_POS];
    for (uint32_t k = 0; k < CHAIN_POS; ++k) s[k] = static_cast<int64_t>(C.ofsp[k]);
    for (uint32_t i = 0; i < NUM_LIMBS; ++i)
        for (uint32_t j = 0; j < NUM_LIMBS; ++j)
            s[i + j] += static_cast<int64_t>(a[i]) * static_cast<int64_t>(b[j]);
    for (uint32_t k = 0; k < NUM_LIMBS; ++k) s[k] -= static_cast<int64_t>(d[k]);

    // W = sum s_k 2^{16k} (>= 0 by OFS), as 36 x 16-bit limbs.
    uint16_t wl[36] = {0};
    int64_t carry = 0;
    for (uint32_t k = 0; k < CHAIN_POS; ++k) { const int64_t tot = s[k] + carry; wl[k] = static_cast<uint16_t>(tot & 0xFFFF); carry = (tot - (tot & 0xFFFF)) >> 16; }
    for (uint32_t k = CHAIN_POS; k < 36; ++k) { const int64_t l = carry & 0xFFFF; wl[k] = static_cast<uint16_t>(l); carry = (carry - l) >> 16; }
    if (carry != 0) return false;

    uint64_t W[9] = {0};
    for (uint32_t k = 0; k < 36; ++k) W[k / 4] |= static_cast<uint64_t>(wl[k]) << (16 * (k % 4));
    uint64_t q[5] = {0};
    for (int rounds = 0; rounds < 8; ++rounds) {
        uint64_t hi[5] = {W[4], W[5], W[6], W[7], W[8]};
        bool hi_zero = true;
        for (uint64_t h : hi) if (h != 0) hi_zero = false;
        if (hi_zero) break;
        unsigned char c = 0;
        for (int i = 0; i < 5; ++i) { const uint64_t s1 = q[i] + c; const unsigned char c1 = (s1 < q[i]) ? 1 : 0; const uint64_t s2 = s1 + hi[i]; c = c1 | ((s2 < s1) ? 1 : 0); q[i] = s2; }
        if (c != 0) return false;
        uint64_t nw[9] = {W[0], W[1], W[2], W[3], 0, 0, 0, 0, 0};
        __uint128_t cc = 0;
        for (int i = 0; i < 5; ++i) { const __uint128_t v = static_cast<__uint128_t>(hi[i]) * C_SMALL + nw[i] + static_cast<uint64_t>(cc); nw[i] = static_cast<uint64_t>(v); cc = v >> 64; }
        nw[5] = static_cast<uint64_t>(cc);
        for (int i = 0; i < 9; ++i) W[i] = nw[i];
    }
    // subtract p while W >= p (final fold); q += 1 each time; remainder must be 0.
    {
        const uint64_t Pw[4] = {0xFFFFFFFEFFFFFC2FULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL};
        auto ge_p = [&](const uint64_t lo[4]) { for (int i = 3; i >= 0; --i) { if (lo[i] != Pw[i]) return lo[i] > Pw[i]; } return true; };
        uint64_t lo[4] = {W[0], W[1], W[2], W[3]}, extra = W[4];
        for (int i = 5; i < 9; ++i) if (W[i] != 0) return false;
        while (extra != 0 || ge_p(lo)) {
            unsigned char bor = 0;
            for (int i = 0; i < 4; ++i) {
                __int128 cur = static_cast<__int128>(lo[i]) - Pw[i] - bor;
                if (cur < 0) { cur += (static_cast<__int128>(1) << 64); bor = 1; } else bor = 0;
                lo[i] = static_cast<uint64_t>(cur);
            }
            if (bor) { if (extra == 0) return false; extra -= 1; }
            unsigned char c = 1;
            for (int i = 0; i < 5 && c; ++i) { q[i] += 1; c = (q[i] == 0) ? 1 : 0; }
        }
        for (int i = 0; i < 4; ++i) if (lo[i] != 0) return false; // exact division
    }
    // q' limbs: 17 x 16-bit, top < 16.
    uint16_t ql[Q_LIMBS];
    for (uint32_t t = 0; t < Q_LIMBS; ++t) ql[t] = static_cast<uint16_t>((q[t / 4] >> (16 * (t % 4))) & 0xFFFF);
    if ((q[4] >> 16) != 0) return false;
    if (ql[16] >= 16) return false;
    if (ql[16] > max_q_top) max_q_top = ql[16];
    // carries: s'_k = s_k - conv(q', p)_k, then the exact carry chain, |c| < 2^23.
    int64_t sp[CHAIN_POS];
    for (uint32_t k = 0; k < CHAIN_POS; ++k) sp[k] = s[k];
    for (uint32_t i = 0; i < Q_LIMBS; ++i)
        for (uint32_t j = 0; j < NUM_LIMBS; ++j)
            sp[i + j] -= static_cast<int64_t>(ql[i]) * static_cast<int64_t>(C.p_limbs[j]);
    int64_t c_prev = 0;
    for (uint32_t k = 0; k < NUM_CARRIES; ++k) {
        const int64_t tot = sp[k] + c_prev;
        if ((tot & 0xFFFF) != 0) return false;
        const int64_t ck = tot >> 16;
        if (ck <= -CARRY_OFFSET || ck >= CARRY_OFFSET) return false;
        const int64_t ac = ck < 0 ? -ck : ck;
        if (ac > max_abs_carry) max_abs_carry = ac;
        c_prev = ck;
    }
    if (sp[32] + c_prev != 0) return false;
    return true;
}

//! One collected chain: A*B - D, all three field elements (D = the product).
struct Chain { U256 a, b, d; };

//! Replicate the complete double-and-add step, capturing every full mult as a
//! chain (a, b, a*b). 8 from the double (Alg 9), 12 from the add (Alg 7).
void CollectStepChains(const ProjPoint& acc, bool bit, std::vector<Chain>& out)
{
    auto mul = [&](const U256& a, const U256& b) { out.push_back(Chain{a, b, MulModP(a, b)}); return MulModP(a, b); };
    // --- double (Alg 9) ---
    const U256 &X = acc.X, &Y = acc.Y, &Z = acc.Z;
    U256 t0 = mul(Y, Y);
    U256 Z3 = AddModP(AddModP(AddModP(t0, t0), AddModP(t0, t0)), AddModP(AddModP(t0, t0), AddModP(t0, t0))); // 8*t0
    U256 t1 = mul(Y, Z);
    U256 t2 = mul(Z, Z);
    t2 = MulModP(kB3, t2);        // const fold (not a chain)
    U256 X3 = mul(t2, Z3);
    U256 Y3 = AddModP(t0, t2);
    Z3 = mul(t1, Z3);
    t1 = AddModP(t2, t2);
    t2 = AddModP(t1, t2);
    t0 = SubModP(t0, t2);
    Y3 = mul(t0, Y3);
    Y3 = AddModP(X3, Y3);
    t1 = mul(X, Y);
    X3 = mul(t0, t1);
    X3 = AddModP(X3, X3);
    const ProjPoint dbl{X3, Y3, Z3};
    // --- add (Alg 7): dbl + Q, Q = bit ? G : O ---
    const ProjPoint Q = bit ? ToProjective(SecpGenerator()) : ProjInfinity();
    const U256 &aX1 = dbl.X, &aY1 = dbl.Y, &aZ1 = dbl.Z, &aX2 = Q.X, &aY2 = Q.Y, &aZ2 = Q.Z;
    U256 u0 = mul(aX1, aX2);
    U256 u1 = mul(aY1, aY2);
    U256 u2 = mul(aZ1, aZ2);
    U256 u3 = AddModP(aX1, aY1);
    U256 u4 = AddModP(aX2, aY2);
    u3 = mul(u3, u4);
    u4 = SubModP(AddModP(aY1, aZ1), u2); // reuse pattern; keep only the chains exact
    U256 rX3 = AddModP(aY2, aZ2);
    U256 tt4 = mul(AddModP(aY1, aZ1), rX3);
    rX3 = AddModP(aX1, aZ1);
    U256 rY3 = AddModP(aX2, aZ2);
    rX3 = mul(rX3, rY3);
    U256 c2 = MulModP(kB3, u2);
    U256 by3 = MulModP(kB3, SubModP(rX3, AddModP(u0, u2)));
    (void)mul(tt4, by3);           // X3 = t4 * Y3
    (void)mul(u3, SubModP(u1, c2)); // t2 = t3 * t1
    (void)mul(by3, AddModP(AddModP(u0, u0), u0)); // Y3 = Y3 * t0
    (void)mul(SubModP(u1, c2), AddModP(u1, c2));  // t1 = t1 * Z3
    (void)mul(AddModP(AddModP(u0, u0), u0), u3);  // t0 = t0 * t3
    (void)mul(AddModP(u1, c2), tt4);              // Z3 = Z3 * t4
    (void)u4;
}

} // namespace

RcbChainAudit AuditRcbStep(const AffinePoint& acc, bool bit)
{
    RcbChainAudit r{};
    r.double_chains = 8;
    r.add_chains = 12;
    std::vector<Chain> chains;
    CollectStepChains(ToProjective(acc), bit, chains);
    r.num_chains = static_cast<uint32_t>(chains.size());
    r.all_close = (r.num_chains == 20);
    r.max_abs_carry = 0;
    r.max_q_top_limb = 0;
    for (const Chain& c : chains) {
        uint16_t a[NUM_LIMBS], b[NUM_LIMBS], d[NUM_LIMBS];
        ToLimbs16(c.a, a); ToLimbs16(c.b, b); ToLimbs16(c.d, d);
        if (!ChainCloses(a, b, d, r.max_q_top_limb, r.max_abs_carry)) r.all_close = false;
    }
    return r;
}

// ============================================================================
// The COMPLETE-FORMULA k*G AIR: a real column-major trace with
// one non-native carry chain per row, and a native CheckTrace evaluating EVERY
// constraint (field layer + all four composition-layer soundness constraints).
// Local copies of the secp_air chain gadget; reduced-operand chains
// so closure matches the AuditRcbStep result. All integer/modular arithmetic
// (the position constraints lift to Z), so no Goldilocks host is needed for the
// native fast-loop; the STK2 STARK measurement is the separate final pass.
// ============================================================================
namespace {

constexpr int NB = 39;                 //!< 16-limb register banks (36 ladder + 3 readout)
constexpr int NLIMB = 16;
constexpr int KG_ROWS_PER_STEP = 32;
constexpr int KG_NUM_CHAINS = 30;      //!< ladder roles 0..29 host a chain; role 31 = bit/select/carry
constexpr int KG_READOUT_CHAINS = 3;   //!< readout roles 0..2: normalize + pin to public P
constexpr int BANK_ONE = -1;           //!< pseudo-bank: constant 1

// Bank indices (see kg_air_design). out bank of ladder chain-role r == 6 + r.
enum : int {
    B_AX = 0, B_AY, B_AZ, B_QX, B_QY, B_QZ,
    B_t0, B_t1, B_t2r, B_t2, B_t0n, B_x3d, B_z3d, B_y3m, B_t1b, B_x3m, B_dxr, B_dyr,
    B_at0, B_at1, B_at2, B_at3, B_at4, B_aX3, B_b3t2, B_b3Y3, B_t0b3, B_aX3o, B_at2o,
    B_aY3o, B_at1o, B_at0o, B_aZ3o, B_nax, B_nay, B_naz,
    B_AZinv, B_Rx, B_Ry            //!< readout: 1/AZ, affine x = AX/AZ, affine y = AY/AZ
};

// Column layout. The scalar-so-far is a LIMB-DECOMPOSED accumulator (16 x 16-bit
// limbs SBL + 16 doubling carries SBC + 128 range crumbs SBCR), replacing the
// earlier single-Fp SB so the bits->scalar recomposition holds for a full
// 256-bit k.
constexpr uint32_t KG_COL_BANK0 = 0;                 // banks: NB*16 = 576 cols
constexpr uint32_t KG_COL_BIT   = NB * NLIMB;        // 624 (39 banks x 16)
constexpr uint32_t KG_COL_SBL   = KG_COL_BIT + 1;    // 577  (scalar accumulator, 16 limbs)
constexpr uint32_t KG_COL_Q     = KG_COL_SBL + 16;   // 593  (q' 17 limbs)
constexpr uint32_t KG_COL_C     = KG_COL_Q + 17;     // 610  (carries 32, offset-encoded)
constexpr uint32_t KG_COL_FCR   = KG_COL_C + 32;     // 642  (fresh crumbs 16*8 = 128)
constexpr uint32_t KG_COL_QCR   = KG_COL_FCR + 128;  // 770  (q' crumbs 16*8 + 2 = 130)
constexpr uint32_t KG_COL_CCR   = KG_COL_QCR + 130;  // 900  (carry crumbs 32*12 = 384)
constexpr uint32_t KG_COL_SBC   = KG_COL_CCR + 384;  // scalar doubling carries, 16
constexpr uint32_t KG_COL_SBCR  = KG_COL_SBC + 16;   // scalar limb range crumbs 16*8 = 128
// Obligation 2: a PROVEN-PERIODIC role selector. ROLE in [0,31] with 5-bit
// decomposition RBIT; boundary ROLE(0)=0 and transition next.ROLE=(ROLE+1)*(1-e31)
// (e31 = product of the 5 bits = [ROLE==31]) FORCE the 32-periodic role pattern,
// so the composition/chain constraints (gated on the committed ROLE) cannot be
// dodged by role misplacement.
constexpr uint32_t KG_COL_ROLE  = KG_COL_SBCR + 128; // proven-periodic role counter
constexpr uint32_t KG_COL_RBIT  = KG_COL_ROLE + 1;   // 5 bits of ROLE
constexpr uint32_t KG_NUM_COLS  = KG_COL_RBIT + 5;
constexpr uint32_t KG_CRUMB_COLS = 128 + 130 + 384;  // 642 (FCR..CCR contiguous)

constexpr int KG_Q_LIMBS = 17;
constexpr int KG_NUM_CARRIES = 32;
constexpr int KG_CHAIN_POS = 33;
constexpr int64_t KG_CARRY_OFFSET = 1LL << 23;
constexpr int KG_CARRY_CRUMBS = 12;
constexpr uint64_t KG_C_SMALL = 0x1000003D1ULL; // 2^256 - p256

struct Term { int coeff; int bank; };

//! Role table: out bank r+6 satisfies (sum A)*(sum B) == out  (mod p256).
struct KgRole { int out; std::vector<Term> A, B; };

const std::vector<KgRole>& KgRoles()
{
    static const std::vector<KgRole> R = {
        /* 0  t0   */ {B_t0,  {{1,B_AY}}, {{1,B_AY}}},
        /* 1  t1   */ {B_t1,  {{1,B_AY}}, {{1,B_AZ}}},
        /* 2  t2r  */ {B_t2r, {{1,B_AZ}}, {{1,B_AZ}}},
        /* 3  t2   */ {B_t2,  {{21,B_t2r}}, {{1,BANK_ONE}}},
        /* 4  t0n  */ {B_t0n, {{1,B_t0},{-3,B_t2}}, {{1,BANK_ONE}}},
        /* 5  x3d  */ {B_x3d, {{1,B_t2}}, {{8,B_t0}}},
        /* 6  z3d  */ {B_z3d, {{1,B_t1}}, {{8,B_t0}}},          // DZ
        /* 7  y3m  */ {B_y3m, {{1,B_t0n}}, {{1,B_t0},{1,B_t2}}},
        /* 8  t1b  */ {B_t1b, {{1,B_AX}}, {{1,B_AY}}},
        /* 9  x3m  */ {B_x3m, {{1,B_t0n}}, {{1,B_t1b}}},
        /* 10 dxr  */ {B_dxr, {{2,B_x3m}}, {{1,BANK_ONE}}},     // DX
        /* 11 dyr  */ {B_dyr, {{1,B_x3d},{1,B_y3m}}, {{1,BANK_ONE}}}, // DY
        /* 12 at0  */ {B_at0, {{1,B_dxr}}, {{1,B_QX}}},
        /* 13 at1  */ {B_at1, {{1,B_dyr}}, {{1,B_QY}}},
        /* 14 at2  */ {B_at2, {{1,B_z3d}}, {{1,B_QZ}}},
        /* 15 at3  */ {B_at3, {{1,B_dxr},{1,B_dyr}}, {{1,B_QX},{1,B_QY}}},
        /* 16 at4  */ {B_at4, {{1,B_dyr},{1,B_z3d}}, {{1,B_QY},{1,B_QZ}}},
        /* 17 aX3  */ {B_aX3, {{1,B_dxr},{1,B_z3d}}, {{1,B_QX},{1,B_QZ}}},
        /* 18 b3t2 */ {B_b3t2, {{21,B_at2}}, {{1,BANK_ONE}}},
        /* 19 b3Y3 */ {B_b3Y3, {{21,B_aX3},{-21,B_at0},{-21,B_at2}}, {{1,BANK_ONE}}},
        /* 20 t0b3 */ {B_t0b3, {{3,B_at0}}, {{1,BANK_ONE}}},
        /* 21 aX3o */ {B_aX3o, {{1,B_at4},{-1,B_at1},{-1,B_at2}}, {{1,B_b3Y3}}},
        /* 22 at2o */ {B_at2o, {{1,B_at3},{-1,B_at0},{-1,B_at1}}, {{1,B_at1},{-1,B_b3t2}}},
        /* 23 aY3o */ {B_aY3o, {{1,B_b3Y3}}, {{1,B_t0b3}}},
        /* 24 at1o */ {B_at1o, {{1,B_at1},{-1,B_b3t2}}, {{1,B_at1},{1,B_b3t2}}},
        /* 25 at0o */ {B_at0o, {{1,B_t0b3}}, {{1,B_at3},{-1,B_at0},{-1,B_at1}}},
        /* 26 aZ3o */ {B_aZ3o, {{1,B_at1},{1,B_b3t2}}, {{1,B_at4},{-1,B_at1},{-1,B_at2}}},
        /* 27 nax  */ {B_nax, {{1,B_at2o},{-1,B_aX3o}}, {{1,BANK_ONE}}},  // RX
        /* 28 nay  */ {B_nay, {{1,B_at1o},{1,B_aY3o}}, {{1,BANK_ONE}}},   // RY
        /* 29 naz  */ {B_naz, {{1,B_aZ3o},{1,B_at0o}}, {{1,BANK_ONE}}},   // RZ
    };
    return R;
}

// Fresh output bank per chain role (crumb-decomposed in KG_COL_FCR at that row).
int KgFreshBank(int role) { return KgRoles()[role].out; }

// ---- limb / constant tables (local copy) ----
void KgToLimbs(const U256& v, int64_t out[NLIMB])
{
    for (int t = 0; t < NLIMB; ++t) out[t] = static_cast<int64_t>((v.w[t / 4] >> (16 * (t % 4))) & 0xFFFF);
}
struct KgConsts {
    int64_t p_limbs[NLIMB];
    int64_t gx_limbs[NLIMB];
    int64_t gy_limbs[NLIMB];
    int64_t ofsp[KG_CHAIN_POS]; // 2^258*p256 (== positions 16..32 hold limbs of 4*p256)
    KgConsts()
    {
        const uint64_t P[4] = {0xFFFFFFFEFFFFFC2FULL, 0xFFFFFFFFFFFFFFFFULL,
                               0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL};
        U256 p; p.w = {P[0], P[1], P[2], P[3]};
        KgToLimbs(p, p_limbs);
        const AffinePoint g = SecpGenerator();
        KgToLimbs(g.x, gx_limbs);
        KgToLimbs(g.y, gy_limbs);
        for (int k = 0; k < KG_CHAIN_POS; ++k) ofsp[k] = 0;
        uint64_t fourp[5] = {0, 0, 0, 0, 0}, carry = 0;
        for (int i = 0; i < 4; ++i) { fourp[i] = (P[i] << 2) | carry; carry = P[i] >> 62; }
        fourp[4] = carry;
        for (int t = 0; t < 17; ++t) ofsp[16 + t] = static_cast<int64_t>((fourp[t / 4] >> (16 * (t % 4))) & 0xFFFF);
    }
};
const KgConsts& KGC() { static const KgConsts c; return c; }

// ---- generic operand-sum template over int64 bank limbs ----
int64_t KgBankLimb(const int64_t* banks, int bank, int limb)
{
    if (bank == BANK_ONE) return (limb == 0) ? 1 : 0;
    return banks[bank * NLIMB + limb];
}

//! t[0..32] = ofsp + (sum A)(sum B) - (sum D), over int64. The relation checked
//! is (sum A)(sum B) - (sum D) == 0 (mod p256). For a ladder chain D = {{1,out}};
//! the readout chains use an explicit D (e.g. the constant 1, or a carried bank).
void KgOperandSumsGen(const std::vector<Term>& A, const std::vector<Term>& B,
                      const std::vector<Term>& D, const int64_t* banks, int64_t t[KG_CHAIN_POS])
{
    const KgConsts& C = KGC();
    for (int k = 0; k < KG_CHAIN_POS; ++k) t[k] = C.ofsp[k];
    int64_t a[NLIMB] = {0}, b[NLIMB] = {0};
    for (const Term& tm : A)
        for (int i = 0; i < NLIMB; ++i) a[i] += static_cast<int64_t>(tm.coeff) * KgBankLimb(banks, tm.bank, i);
    for (const Term& tm : B)
        for (int j = 0; j < NLIMB; ++j) b[j] += static_cast<int64_t>(tm.coeff) * KgBankLimb(banks, tm.bank, j);
    for (int i = 0; i < NLIMB; ++i)
        for (int j = 0; j < NLIMB; ++j)
            t[i + j] += a[i] * b[j];
    for (const Term& tm : D)
        for (int k = 0; k < NLIMB; ++k) t[k] -= static_cast<int64_t>(tm.coeff) * KgBankLimb(banks, tm.bank, k);
}

//! Ladder chain role r: D = {{1, out}} (the fresh output bank).
void KgOperandSums(int role, const int64_t* banks, int64_t t[KG_CHAIN_POS])
{
    const KgRole& R = KgRoles()[role];
    KgOperandSumsGen(R.A, R.B, {{1, R.out}}, banks, t);
}

//! Compute out bank value (reduced) from the role's operand expression and the
//! already-computed earlier banks — this makes the trace satisfy the chain
//! relation by construction (out = (sumA)(sumB) mod p).
U256 KgEvalTerms(const std::vector<Term>& terms, const U256 bankvals[NB])
{
    U256 acc = kZero;
    for (const Term& tm : terms) {
        const U256 v = (tm.bank == BANK_ONE) ? kOne : bankvals[tm.bank];
        const int c = tm.coeff < 0 ? -tm.coeff : tm.coeff;
        const U256 cv = MulModP(v, U256{{static_cast<uint64_t>(c), 0, 0, 0}});
        acc = tm.coeff < 0 ? SubModP(acc, cv) : AddModP(acc, cv);
    }
    return acc;
}

// ---- column-major trace ----
using KgTrace = std::vector<std::vector<int64_t>>; // [KG_NUM_COLS][rows]

void KgSetCrumbs(KgTrace& tr, uint32_t col0, uint32_t row, uint64_t value, int ncrumbs)
{
    for (int t = 0; t < ncrumbs; ++t) { tr[col0 + t][row] = static_cast<int64_t>(value & 3); value >>= 2; }
}

//! Write the proven-periodic role selector: ROLE = j and its 5 binary bits.
void KgSetRole(KgTrace& tr, uint32_t row, int j)
{
    tr[KG_COL_ROLE][row] = j;
    for (int b = 0; b < 5; ++b) tr[KG_COL_RBIT + b][row] = (j >> b) & 1;
}

//! Compute + write one chain row's q', carries and crumbs (mirrors secp_air's
//! FillChainWitness) from the precomputed position sums `s`. Fail-closed; updates
//! the running maxima. `fresh` is the freshly-introduced value's limbs
//! (crumb-decomposed in KG_COL_FCR).
bool KgFillChain(KgTrace& tr, uint32_t row, const int64_t s_in[KG_CHAIN_POS],
                 const int64_t fresh[NLIMB], uint32_t& max_q_top, int64_t& max_abs_carry)
{
    const KgConsts& C = KGC();
    int64_t s[KG_CHAIN_POS];
    for (int k = 0; k < KG_CHAIN_POS; ++k) s[k] = s_in[k];

    // W = sum s_k 2^{16k} (>= 0 by OFS) as 36 x 16-bit limbs.
    uint16_t wl[36] = {0};
    int64_t carry = 0;
    for (int k = 0; k < KG_CHAIN_POS; ++k) { const int64_t tot = s[k] + carry; wl[k] = static_cast<uint16_t>(tot & 0xFFFF); carry = (tot - (tot & 0xFFFF)) >> 16; }
    for (int k = KG_CHAIN_POS; k < 36; ++k) { const int64_t l = carry & 0xFFFF; wl[k] = static_cast<uint16_t>(l); carry = (carry - l) >> 16; }
    if (carry != 0) return false;

    uint64_t W[9] = {0};
    for (int k = 0; k < 36; ++k) W[k / 4] |= static_cast<uint64_t>(wl[k]) << (16 * (k % 4));
    uint64_t q[5] = {0};
    for (int rounds = 0; rounds < 8; ++rounds) {
        uint64_t hi[5] = {W[4], W[5], W[6], W[7], W[8]};
        bool hi_zero = true;
        for (uint64_t h : hi) if (h != 0) hi_zero = false;
        if (hi_zero) break;
        unsigned char c = 0;
        for (int i = 0; i < 5; ++i) { const uint64_t s1 = q[i] + c; const unsigned char c1 = (s1 < q[i]) ? 1 : 0; const uint64_t s2 = s1 + hi[i]; c = c1 | ((s2 < s1) ? 1 : 0); q[i] = s2; }
        if (c != 0) return false;
        uint64_t nw[9] = {W[0], W[1], W[2], W[3], 0, 0, 0, 0, 0};
        __uint128_t cc = 0;
        for (int i = 0; i < 5; ++i) { const __uint128_t v = static_cast<__uint128_t>(hi[i]) * KG_C_SMALL + nw[i] + static_cast<uint64_t>(cc); nw[i] = static_cast<uint64_t>(v); cc = v >> 64; }
        nw[5] = static_cast<uint64_t>(cc);
        for (int i = 0; i < 9; ++i) W[i] = nw[i];
    }
    { // final fold: subtract p while W >= p, q += 1 each time; remainder must be 0.
        const uint64_t Pw[4] = {0xFFFFFFFEFFFFFC2FULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL};
        auto ge_p = [&](const uint64_t lo[4]) { for (int i = 3; i >= 0; --i) { if (lo[i] != Pw[i]) return lo[i] > Pw[i]; } return true; };
        uint64_t lo[4] = {W[0], W[1], W[2], W[3]}, extra = W[4];
        for (int i = 5; i < 9; ++i) if (W[i] != 0) return false;
        while (extra != 0 || ge_p(lo)) {
            unsigned char bor = 0;
            for (int i = 0; i < 4; ++i) {
                __int128 cur = static_cast<__int128>(lo[i]) - Pw[i] - bor;
                if (cur < 0) { cur += (static_cast<__int128>(1) << 64); bor = 1; } else bor = 0;
                lo[i] = static_cast<uint64_t>(cur);
            }
            if (bor) { if (extra == 0) return false; extra -= 1; }
            unsigned char c = 1;
            for (int i = 0; i < 5 && c; ++i) { q[i] += 1; c = (q[i] == 0) ? 1 : 0; }
        }
        for (int i = 0; i < 4; ++i) if (lo[i] != 0) return false;
    }
    // q' limbs: 17 x 16-bit, top < 16.
    uint16_t ql[KG_Q_LIMBS];
    for (int t = 0; t < KG_Q_LIMBS; ++t) ql[t] = static_cast<uint16_t>((q[t / 4] >> (16 * (t % 4))) & 0xFFFF);
    if ((q[4] >> 16) != 0) return false;
    if (ql[16] >= 16) return false;
    if (ql[16] > max_q_top) max_q_top = ql[16];

    // carries: s'_k = s_k - conv(q', p)_k, exact carry chain, |c| < 2^23.
    int64_t carries[KG_NUM_CARRIES];
    int64_t sp[KG_CHAIN_POS];
    for (int k = 0; k < KG_CHAIN_POS; ++k) sp[k] = s[k];
    for (int i = 0; i < KG_Q_LIMBS; ++i)
        for (int j = 0; j < NLIMB; ++j)
            sp[i + j] -= static_cast<int64_t>(ql[i]) * C.p_limbs[j];
    int64_t c_prev = 0;
    for (int k = 0; k < KG_NUM_CARRIES; ++k) {
        const int64_t tot = sp[k] + c_prev;
        if ((tot & 0xFFFF) != 0) return false;
        const int64_t ck = tot >> 16;
        if (ck <= -KG_CARRY_OFFSET || ck >= KG_CARRY_OFFSET) return false;
        const int64_t ac = ck < 0 ? -ck : ck;
        if (ac > max_abs_carry) max_abs_carry = ac;
        carries[k] = ck;
        c_prev = ck;
    }
    if (sp[32] + c_prev != 0) return false;

    // write cells.
    for (int t = 0; t < KG_Q_LIMBS; ++t) tr[KG_COL_Q + t][row] = ql[t];
    for (int k = 0; k < KG_NUM_CARRIES; ++k) tr[KG_COL_C + k][row] = carries[k] + KG_CARRY_OFFSET;
    for (int l = 0; l < NLIMB; ++l) {
        KgSetCrumbs(tr, KG_COL_FCR + 8 * l, row, static_cast<uint64_t>(fresh[l]), 8);
        KgSetCrumbs(tr, KG_COL_QCR + 8 * l, row, ql[l], 8);
    }
    KgSetCrumbs(tr, KG_COL_QCR + 128, row, ql[16], 2);
    for (int k = 0; k < KG_NUM_CARRIES; ++k)
        KgSetCrumbs(tr, KG_COL_CCR + KG_CARRY_CRUMBS * k, row, static_cast<uint64_t>(carries[k] + KG_CARRY_OFFSET), KG_CARRY_CRUMBS);
    return true;
}

//! Build one step's 36 reduced bank values from the input projective acc + bit.
//! bankvals[0..5] set from acc + Q(bit); bankvals[6..35] computed from the roles.
void KgComputeStepBanks(const ProjPoint& acc, bool bit, U256 bankvals[NB])
{
    bankvals[B_AX] = acc.X; bankvals[B_AY] = acc.Y; bankvals[B_AZ] = acc.Z;
    if (bit) { const AffinePoint g = SecpGenerator(); bankvals[B_QX] = g.x; bankvals[B_QY] = g.y; bankvals[B_QZ] = kOne; }
    else     { bankvals[B_QX] = kZero; bankvals[B_QY] = kOne; bankvals[B_QZ] = kZero; }
    const std::vector<KgRole>& R = KgRoles();
    for (int r = 0; r < KG_NUM_CHAINS; ++r)
        bankvals[R[r].out] = MulModP(KgEvalTerms(R[r].A, bankvals), KgEvalTerms(R[r].B, bankvals));
}

//! 2*v + bit as a 256-bit integer (no reduction; the scalar-so-far stays < 2^256
//! for any k < 2^256 under MSB-first doubling).
U256 KgDoubleAddBit(const U256& v, bool bit)
{
    U256 r{}; uint64_t carry = bit ? 1u : 0u;
    for (int i = 0; i < 4; ++i) { const uint64_t nw = (v.w[i] << 1) | carry; carry = v.w[i] >> 63; r.w[i] = nw; }
    return r; // carry (bit 256) is 0 for valid scalars
}

//! Fill the 32 rows of step `step` (row0 = step*32) into the trace. Banks held
//! constant across the step; each chain role's q'/carries/crumbs written; bit at
//! role 31; the limb-decomposed scalar-so-far (SBL) + its doubling carries (SBC,
//! at role 31) + range crumbs (SBCR) written. `sb_in` is the scalar-so-far P_s.
bool KgBuildStep(KgTrace& tr, uint32_t step, const ProjPoint& acc, bool bit, const U256& sb_in,
                 ProjPoint& next_acc, uint32_t& max_q_top, int64_t& max_abs_carry)
{
    U256 bankvals[NB];
    KgComputeStepBanks(acc, bit, bankvals);
    int64_t bankLimbs[NB * NLIMB];
    for (int b = 0; b < NB; ++b) { int64_t l[NLIMB]; KgToLimbs(bankvals[b], l); for (int i = 0; i < NLIMB; ++i) bankLimbs[b * NLIMB + i] = l[i]; }
    int64_t sbl[NLIMB]; KgToLimbs(sb_in, sbl);

    const uint32_t row0 = step * KG_ROWS_PER_STEP;
    for (int j = 0; j < KG_ROWS_PER_STEP; ++j) {
        const uint32_t row = row0 + j;
        for (int b = 0; b < NB; ++b)
            for (int i = 0; i < NLIMB; ++i) tr[KG_COL_BANK0 + b * NLIMB + i][row] = bankLimbs[b * NLIMB + i];
        for (int l = 0; l < NLIMB; ++l) {
            tr[KG_COL_SBL + l][row] = sbl[l];                        // scalar-so-far, constant across the step
            KgSetCrumbs(tr, KG_COL_SBCR + 8 * l, row, static_cast<uint64_t>(sbl[l]), 8); // range crumbs
        }
        tr[KG_COL_BIT][row] = (j == 31 && bit) ? 1 : 0;
        KgSetRole(tr, row, j);
    }
    // Doubling carries for the role-31 transition next.SBL = 2*SBL + bit.
    {
        int64_t c = 0;
        for (int l = 0; l < NLIMB; ++l) {
            const int64_t val = 2 * sbl[l] + (l == 0 ? (bit ? 1 : 0) : 0) + c;
            const int64_t cout = val >> 16;
            tr[KG_COL_SBC + l][row0 + 31] = cout;                    // carries live on the role-31 row
            c = cout;
        }
    }
    for (int role = 0; role < KG_NUM_CHAINS; ++role) {
        int64_t fresh[NLIMB];
        for (int i = 0; i < NLIMB; ++i) fresh[i] = bankLimbs[KgFreshBank(role) * NLIMB + i];
        int64_t s[KG_CHAIN_POS];
        KgOperandSums(role, bankLimbs, s);
        if (!KgFillChain(tr, row0 + role, s, fresh, max_q_top, max_abs_carry)) return false;
    }
    next_acc = ProjPoint{bankvals[B_nax], bankvals[B_nay], bankvals[B_naz]};
    return true;
}

// ---- readout block: normalize the final projective acc to affine and PIN it to
// the public output point P (obligation 1). Roles 0..2 are non-native chains
// AZ*AZinv==1, Rx==AX*AZinv, Ry==AY*AZinv; a boundary then pins (Rx,Ry) == P. ----
struct KgReadoutRole { int fresh; std::vector<Term> A, B, D; };
const std::vector<KgReadoutRole>& KgReadoutRoles()
{
    static const std::vector<KgReadoutRole> R = {
        /* 0 */ {B_AZinv, {{1, B_AZ}}, {{1, B_AZinv}}, {{1, BANK_ONE}}},   // AZ*AZinv == 1
        /* 1 */ {B_Rx,    {{1, B_AX}}, {{1, B_AZinv}}, {{1, B_Rx}}},       // AX*AZinv == Rx
        /* 2 */ {B_Ry,    {{1, B_AY}}, {{1, B_AZinv}}, {{1, B_Ry}}},       // AY*AZinv == Ry
    };
    return R;
}

//! Fill the readout block (rows row0..row0+31): carry the final projective acc
//! into AX,AY,AZ; compute AZinv, Rx, Ry; run the 3 normalization chains. The
//! scalar accumulator SBL is carried unchanged (= k) for the boundary pin.
bool KgBuildReadout(KgTrace& tr, uint32_t row0, const ProjPoint& acc, const U256& kval,
                    uint32_t& max_q_top, int64_t& max_abs_carry)
{
    if (IsInfinity(acc)) return false; // k == 0 mod n: no affine readout (excluded)
    U256 bankvals[NB];
    for (int b = 0; b < NB; ++b) bankvals[b] = kZero;
    bankvals[B_AX] = acc.X; bankvals[B_AY] = acc.Y; bankvals[B_AZ] = acc.Z;
    const U256 azinv = InvModP(acc.Z);
    bankvals[B_AZinv] = azinv;
    bankvals[B_Rx] = MulModP(acc.X, azinv);
    bankvals[B_Ry] = MulModP(acc.Y, azinv);

    int64_t bankLimbs[NB * NLIMB];
    for (int b = 0; b < NB; ++b) { int64_t l[NLIMB]; KgToLimbs(bankvals[b], l); for (int i = 0; i < NLIMB; ++i) bankLimbs[b * NLIMB + i] = l[i]; }
    int64_t sbl[NLIMB]; KgToLimbs(kval, sbl);

    for (int j = 0; j < KG_ROWS_PER_STEP; ++j) {
        const uint32_t row = row0 + j;
        for (int b = 0; b < NB; ++b)
            for (int i = 0; i < NLIMB; ++i) tr[KG_COL_BANK0 + b * NLIMB + i][row] = bankLimbs[b * NLIMB + i];
        for (int l = 0; l < NLIMB; ++l) {
            tr[KG_COL_SBL + l][row] = sbl[l];
            KgSetCrumbs(tr, KG_COL_SBCR + 8 * l, row, static_cast<uint64_t>(sbl[l]), 8);
        }
        KgSetRole(tr, row, j);
    }
    const std::vector<KgReadoutRole>& RO = KgReadoutRoles();
    for (int role = 0; role < KG_READOUT_CHAINS; ++role) {
        int64_t fresh[NLIMB];
        for (int i = 0; i < NLIMB; ++i) fresh[i] = bankLimbs[RO[role].fresh * NLIMB + i];
        int64_t s[KG_CHAIN_POS];
        KgOperandSumsGen(RO[role].A, RO[role].B, RO[role].D, bankLimbs, s);
        if (!KgFillChain(tr, row0 + role, s, fresh, max_q_top, max_abs_carry)) return false;
    }
    return true;
}

//! Verify one chain row's position/carry recurrence from the trace cells, given
//! the operand position sums `s` (recomputed from the row's banks). Exact ==0.
bool KgCheckChainRow(const KgTrace& tr, uint32_t r, const int64_t s[KG_CHAIN_POS])
{
    const KgConsts& C = KGC();
    int64_t sp[KG_CHAIN_POS];
    for (int kk = 0; kk < KG_CHAIN_POS; ++kk) sp[kk] = s[kk];
    for (int i = 0; i < KG_Q_LIMBS; ++i)
        for (int j = 0; j < NLIMB; ++j)
            sp[i + j] -= tr[KG_COL_Q + i][r] * C.p_limbs[j];
    int64_t c_prev = 0;
    for (int kk = 0; kk < KG_NUM_CARRIES; ++kk) {
        const int64_t ck = tr[KG_COL_C + kk][r] - KG_CARRY_OFFSET;
        if (sp[kk] + c_prev - (1LL << 16) * ck != 0) return false;
        c_prev = ck;
    }
    return sp[32] + c_prev == 0;
}

// ---- native CheckTrace: EVERY constraint over the built trace, exact ==0.
// `kpub` = public scalar limbs (bits->scalar target); `px`,`py` = the PUBLIC
// output point P's affine limbs (obligation 1: the final acc is PINNED to P).
// The trace is nsteps ladder blocks + one readout block (rows N = (nsteps+1)*32).
bool KgCheckTrace(const KgTrace& tr, uint32_t nsteps, const int64_t kpub[NLIMB],
                  const int64_t px[NLIMB], const int64_t py[NLIMB])
{
    const KgConsts& C = KGC();
    const uint32_t N = (nsteps + 1) * KG_ROWS_PER_STEP;
    const uint32_t readout_row0 = nsteps * KG_ROWS_PER_STEP;
    auto cell = [&](uint32_t col, uint32_t row) { return tr[col][row]; };

    for (uint32_t r = 0; r < N; ++r) {
        // ---- (2) proven-periodic role selector: RBIT booleanity, ROLE
        //      recomposition, and the transition that FORCES the 32-periodic
        //      pattern. Dispatch below is on the COMMITTED ROLE, not on r%32. ----
        int64_t e31 = 1;
        for (int b = 0; b < 5; ++b) {
            const int64_t bit = cell(KG_COL_RBIT + b, r);
            if (bit * (bit - 1) != 0) return false;
            e31 *= bit;
        }
        {
            int64_t rec = 0;
            for (int b = 0; b < 5; ++b) rec += (int64_t{1} << b) * cell(KG_COL_RBIT + b, r);
            if (cell(KG_COL_ROLE, r) != rec) return false;
        }
        const int64_t role = cell(KG_COL_ROLE, r);
        if (r + 1 < N) { // periodicity: next.ROLE = (ROLE+1)*(1 - [ROLE==31])
            if (cell(KG_COL_ROLE, r + 1) != (role + 1) * (1 - e31)) return false;
        }
        const bool readout = (r >= readout_row0);

        // ---- every row: chain crumb booleanity + q'/carry recomposition ----
        for (uint32_t c = 0; c < KG_CRUMB_COLS; ++c) {
            const int64_t v = cell(KG_COL_FCR + c, r);
            if (v * (v - 1) * (v - 2) * (v - 3) != 0) return false;
        }
        for (int l = 0; l < 16; ++l) {
            int64_t rec = 0, w = 1;
            for (int t = 0; t < 8; ++t) { rec += w * cell(KG_COL_QCR + 8 * l + t, r); w *= 4; }
            if (cell(KG_COL_Q + l, r) != rec) return false;
        }
        if (cell(KG_COL_Q + 16, r) != cell(KG_COL_QCR + 128, r) + 4 * cell(KG_COL_QCR + 129, r)) return false;
        for (int l = 0; l < KG_NUM_CARRIES; ++l) {
            int64_t rec = 0, w = 1;
            for (int t = 0; t < KG_CARRY_CRUMBS; ++t) { rec += w * cell(KG_COL_CCR + KG_CARRY_CRUMBS * l + t, r); w *= 4; }
            if (cell(KG_COL_C + l, r) != rec) return false;
        }
        // ---- (3) scalar accumulator range (SBCR crumbs + SBL recomposition) and
        //      doubling-carry booleanity (SBC in {0,1}). ----
        for (int l = 0; l < NLIMB; ++l) {
            int64_t rec = 0, w = 1;
            for (int t = 0; t < 8; ++t) {
                const int64_t v = cell(KG_COL_SBCR + 8 * l + t, r);
                if (v * (v - 1) * (v - 2) * (v - 3) != 0) return false;
                rec += w * v; w *= 4;
            }
            if (cell(KG_COL_SBL + l, r) != rec) return false;
            const int64_t cc = cell(KG_COL_SBC + l, r);
            if (cc * (cc - 1) != 0) return false;
        }

        // ---- (1) copy: banks + scalar-acc constant across the block (roles 0..30
        //      -> next row); the ladder boundary (role 31) carries the accumulator. ----
        if (role != KG_ROWS_PER_STEP - 1) {
            const uint32_t rn = r + 1;
            for (int b = 0; b < NB; ++b)
                for (int i = 0; i < NLIMB; ++i)
                    if (cell(KG_COL_BANK0 + b * NLIMB + i, rn) != cell(KG_COL_BANK0 + b * NLIMB + i, r)) return false;
            for (int l = 0; l < NLIMB; ++l)
                if (cell(KG_COL_SBL + l, rn) != cell(KG_COL_SBL + l, r)) return false;
        }

        auto fresh_recomp = [&](int fresh_bank) -> bool {
            for (int l = 0; l < NLIMB; ++l) {
                int64_t rec = 0, w = 1;
                for (int t = 0; t < 8; ++t) { rec += w * cell(KG_COL_FCR + 8 * l + t, r); w *= 4; }
                if (cell(KG_COL_BANK0 + fresh_bank * NLIMB + l, r) != rec) return false;
            }
            return true;
        };
        auto row_banks = [&](int64_t banks[NB * NLIMB]) {
            for (int b = 0; b < NB; ++b) for (int i = 0; i < NLIMB; ++i) banks[b * NLIMB + i] = cell(KG_COL_BANK0 + b * NLIMB + i, r);
        };

        if (!readout) {
            // ================= LADDER BLOCK =================
            if (role < KG_NUM_CHAINS) {
                const int outbank = KgFreshBank(role);
                if (!fresh_recomp(outbank)) return false;
                int64_t banks[NB * NLIMB]; row_banks(banks);
                int64_t s[KG_CHAIN_POS];
                KgOperandSums(role, banks, s);
                if (!KgCheckChainRow(tr, r, s)) return false;
            } else if (role == KG_ROWS_PER_STEP - 1) {
                // ---- role 31: bit-forced select + acc carry + scalar doubling ----
                const int64_t bit = cell(KG_COL_BIT, r);
                if (bit * bit - bit != 0) return false;                      // (2) booleanity
                for (int l = 0; l < NLIMB; ++l) {                            // (2) bit-forced select
                    if (cell(KG_COL_BANK0 + B_QX * NLIMB + l, r) != bit * C.gx_limbs[l]) return false;
                    if (cell(KG_COL_BANK0 + B_QY * NLIMB + l, r) != bit * C.gy_limbs[l] + (1 - bit) * (l == 0 ? 1 : 0)) return false;
                    if (cell(KG_COL_BANK0 + B_QZ * NLIMB + l, r) != bit * (l == 0 ? 1 : 0)) return false;
                }
                const uint32_t rn = r + 1;                                   // next block row 0
                for (int l = 0; l < NLIMB; ++l) {                            // (1) acc carry, no re-seed
                    if (cell(KG_COL_BANK0 + B_AX * NLIMB + l, rn) != cell(KG_COL_BANK0 + B_nax * NLIMB + l, r)) return false;
                    if (cell(KG_COL_BANK0 + B_AY * NLIMB + l, rn) != cell(KG_COL_BANK0 + B_nay * NLIMB + l, r)) return false;
                    if (cell(KG_COL_BANK0 + B_AZ * NLIMB + l, rn) != cell(KG_COL_BANK0 + B_naz * NLIMB + l, r)) return false;
                }
                int64_t cin = 0;                                            // (3) scalar recomposition
                for (int l = 0; l < NLIMB; ++l) {
                    const int64_t val = 2 * cell(KG_COL_SBL + l, r) + (l == 0 ? bit : 0) + cin;
                    const int64_t cout = cell(KG_COL_SBC + l, r);
                    if (val - cell(KG_COL_SBL + l, rn) - (1LL << 16) * cout != 0) return false;
                    cin = cout;
                }
                if (cell(KG_COL_SBC + 15, r) != 0) return false;            // no 256-bit overflow
            }
        } else {
            // ================= READOUT BLOCK (obligation 1) =================
            const std::vector<KgReadoutRole>& RO = KgReadoutRoles();
            if (role < KG_READOUT_CHAINS) {
                if (!fresh_recomp(RO[role].fresh)) return false;
                int64_t banks[NB * NLIMB]; row_banks(banks);
                int64_t s[KG_CHAIN_POS];
                KgOperandSumsGen(RO[role].A, RO[role].B, RO[role].D, banks, s);
                if (!KgCheckChainRow(tr, r, s)) return false;
            }
            // roles 3..31 of the readout block are padding (only every-row checks).
        }
    }

    // ---- boundary constraints ----
    for (int l = 0; l < NLIMB; ++l) {
        if (cell(KG_COL_BANK0 + B_AX * NLIMB + l, 0) != 0) return false;                 // start acc == O
        if (cell(KG_COL_BANK0 + B_AY * NLIMB + l, 0) != (l == 0 ? 1 : 0)) return false;
        if (cell(KG_COL_BANK0 + B_AZ * NLIMB + l, 0) != 0) return false;
        if (cell(KG_COL_SBL + l, 0) != 0) return false;                                  // scalar acc starts at 0
        if (cell(KG_COL_SBL + l, readout_row0) != kpub[l]) return false;                 // (3) final scalar == public k
        if (cell(KG_COL_BANK0 + B_Rx * NLIMB + l, readout_row0) != px[l]) return false;  // (1) output x == public Px
        if (cell(KG_COL_BANK0 + B_Ry * NLIMB + l, readout_row0) != py[l]) return false;  // (1) output y == public Py
    }
    if (cell(KG_COL_ROLE, 0) != 0) return false;                                         // (2) role counter anchored at 0
    return true;
}

} // namespace

uint64_t KgStarkProofBytes(uint32_t trace_length)
{
    // Same closed form as secp_air::SecpProofExactLength, with num_columns bound
    // to the AS-BUILT k*G shape (KG_NUM_COLS = 1482). blowup/queries/grinding are
    // the shared STK2 profile; a POSEIDON digest is POSEIDON_CAPACITY(4) x 8 = 32 B.
    if (trace_length == 0 || (trace_length & (trace_length - 1)) != 0) return 0;
    const uint32_t blowup = secpspike::SECP_BLOWUP_FACTOR;   // 128
    const uint32_t queries = secpspike::SECP_NUM_QUERIES;    // 27
    const uint32_t num_columns = KG_NUM_COLS;                // 1482
    uint32_t fri_layers = 0;
    for (uint32_t t = trace_length; t > 2; t /= 2) ++fri_layers;
    const uint64_t lde = static_cast<uint64_t>(trace_length) * blowup;
    uint32_t depth = 0; for (uint64_t t = lde; t > 1; t >>= 1) ++depth;
    uint32_t final_domain = 0;
    if (!stark::FinalFriDomainSize(static_cast<uint32_t>(lde), fri_layers, final_domain)) return 0;
    uint32_t final_len = 0;
    if (!stark::FinalFriPolynomialLength(final_domain, blowup, final_len)) return 0;

    const uint64_t header = 4 + 1 + 4 * 6 + 8; // magic + version + 6 u32 (incl. nsteps) + grinding u64
    const uint64_t publics = 64;               // P' = x||y
    const uint64_t commitments = 2 * 32;       // trace + constraint Merkle roots
    const uint64_t ood = (2ull * num_columns + 1) * 8;
    const uint64_t fri_commits = static_cast<uint64_t>(fri_layers) * 32;
    const uint64_t fri_final = static_cast<uint64_t>(final_len) * 8;
    uint64_t per_query = static_cast<uint64_t>(num_columns) * 8 + static_cast<uint64_t>(depth) * 32;
    per_query += 8 + static_cast<uint64_t>(depth) * 32;
    for (uint32_t l = 0; l < fri_layers; ++l) per_query += 2 * 8 + static_cast<uint64_t>(depth - 1 - l) * 32;
    return header + publics + commitments + ood + fri_commits + fri_final +
           static_cast<uint64_t>(queries) * per_query;
}

KgAirShape GetKgAirShape()
{
    KgAirShape s{};
    s.banks = NB;
    s.rows_per_step = KG_ROWS_PER_STEP;
    s.chains_per_step = KG_NUM_CHAINS;      // 30
    s.double_chains = 12;                   // t0,t1,t2r,t2,t0n,x3d,z3d,y3m,t1b,x3m,dxr,dyr
    s.add_chains = 15;                      // at0..aX3, b3t2, b3Y3, t0b3, aX3o..aZ3o
    s.reduce_chains = 3;                    // nax, nay, naz
    s.columns = KG_NUM_COLS;                // 1482
    s.crumb_columns = KG_CRUMB_COLS;        // 642
    return s;
}

bool KgAirStepChainsClose(const ProjPoint& acc, bool bit,
                          uint32_t& max_q_top_limb, int64_t& max_abs_carry,
                          uint32_t& chains_closed)
{
    U256 bankvals[NB];
    KgComputeStepBanks(acc, bit, bankvals);
    int64_t bankLimbs[NB * NLIMB];
    for (int b = 0; b < NB; ++b) { int64_t l[NLIMB]; KgToLimbs(bankvals[b], l); for (int i = 0; i < NLIMB; ++i) bankLimbs[b * NLIMB + i] = l[i]; }
    max_q_top_limb = 0; max_abs_carry = 0; chains_closed = 0;
    KgTrace tr(KG_NUM_COLS, std::vector<int64_t>(KG_ROWS_PER_STEP, 0));
    bool all = true;
    for (int role = 0; role < KG_NUM_CHAINS; ++role) {
        int64_t fresh[NLIMB];
        for (int i = 0; i < NLIMB; ++i) fresh[i] = bankLimbs[KgFreshBank(role) * NLIMB + i];
        int64_t s[KG_CHAIN_POS];
        KgOperandSums(role, bankLimbs, s);
        if (KgFillChain(tr, role, s, fresh, max_q_top_limb, max_abs_carry)) ++chains_closed;
        else all = false;
    }
    return all && chains_closed == KG_NUM_CHAINS;
}

namespace {
//! Build a full k*G trace for k32 (MSB-first, full 256-bit): nbits ladder blocks
//! + one readout block that normalizes and pins the output. On success sets `tr`,
//! the public scalar limbs `kpub`, and the trace's claimed affine output. The
//! PUBLIC point P for the boundary pin is supplied INDEPENDENTLY by the caller
//! (the reference k*G), so the pin is a real binding. Fail-closed (incl. k == 0).
bool KgBuildFullTrace(std::span<const unsigned char> k32, uint32_t nbits, KgTrace& tr,
                      int64_t kpub[NLIMB], AffinePoint& affine_out,
                      uint32_t& max_q_top, int64_t& max_carry)
{
    if (k32.size() != 32 || nbits == 0 || nbits > 512) return false;
    // A 32-byte scalar has 256 bits; nbits may exceed 256 (leading zeros) so the
    // STARK's (nbits+1)-block trace hits a power of two. Bits >= 256 are 0. If
    // nbits < 256, any significant bit at/above nbits is rejected (would desync k).
    auto kbit = [&](uint32_t bitpos) -> int {
        return (bitpos < 256) ? ((k32[31 - bitpos / 8] >> (bitpos % 8)) & 1) : 0;
    };
    if (nbits < 256)
        for (uint32_t bitpos = nbits; bitpos < 256; ++bitpos)
            if (kbit(bitpos)) return false;
    const secpspike::U256 kval = secpspike::U256FromBytesBE(k32);
    KgToLimbs(kval, kpub);

    const uint32_t nblocks = nbits + 1; // ladder blocks + readout block
    tr.assign(KG_NUM_COLS, std::vector<int64_t>(static_cast<size_t>(nblocks) * KG_ROWS_PER_STEP, 0));
    ProjPoint acc = ProjInfinity();
    U256 sb = kZero;
    max_q_top = 0; max_carry = 0;
    for (uint32_t step = 0; step < nbits; ++step) {
        const uint32_t bitpos = nbits - 1 - step; // MSB-first
        const bool bit = kbit(bitpos) != 0;
        ProjPoint nacc;
        if (!KgBuildStep(tr, step, acc, bit, sb, nacc, max_q_top, max_carry)) return false;
        acc = nacc;
        sb = KgDoubleAddBit(sb, bit);
    }
    // Readout block: normalize + pin the output.
    if (!KgBuildReadout(tr, nbits * KG_ROWS_PER_STEP, acc, kval, max_q_top, max_carry)) return false;
    return ToAffine(acc, affine_out);
}

//! The public point P = k*G (independent reference), as affine limbs.
bool KgReferencePointLimbs(std::span<const unsigned char> k32, int64_t px[NLIMB], int64_t py[NLIMB])
{
    AffinePoint ref;
    if (!ScalarMulG(k32, ref)) return false;
    KgToLimbs(ref.x, px);
    KgToLimbs(ref.y, py);
    return true;
}
} // namespace

bool KgAirTamperRejected(std::span<const unsigned char> k32, uint32_t nbits,
                         uint32_t tamper_col, uint32_t tamper_row)
{
    KgTrace tr; int64_t kpub[NLIMB], px[NLIMB], py[NLIMB]; AffinePoint aff; uint32_t qt; int64_t mc;
    if (!KgBuildFullTrace(k32, nbits, tr, kpub, aff, qt, mc)) return false;
    if (!KgReferencePointLimbs(k32, px, py)) return false; // independent public P
    if (tamper_col >= KG_NUM_COLS || tamper_row >= tr[0].size()) return false;
    if (!KgCheckTrace(tr, nbits, kpub, px, py)) return false; // must be valid before tampering
    tr[tamper_col][tamper_row] += 1;                          // corrupt exactly one cell
    return !KgCheckTrace(tr, nbits, kpub, px, py);            // expect rejection
}

KgAirCheck KgAirNativeCheck(std::span<const unsigned char> k32, uint32_t nbits)
{
    KgAirCheck out{};
    out.nsteps = nbits;
    out.columns = KG_NUM_COLS;
    out.rows = (nbits + 1) * KG_ROWS_PER_STEP;

    KgTrace tr; int64_t kpub[NLIMB], px[NLIMB], py[NLIMB]; AffinePoint aff;
    uint32_t max_q_top; int64_t max_carry;
    if (!KgBuildFullTrace(k32, nbits, tr, kpub, aff, max_q_top, max_carry)) return out;
    if (!KgReferencePointLimbs(k32, px, py)) return out; // independent public P = reference k*G
    out.built = true;
    out.max_q_top_limb = max_q_top;
    out.max_abs_carry = max_carry;
    out.point = aff;

    // CheckTrace PINS the trace's normalized output to the independent public
    // point P (obligation 1): check_passed implies the trace computed exactly P.
    out.check_passed = KgCheckTrace(tr, nbits, kpub, px, py);

    // Independent cross-lock of the readout to libsecp256k1's k*G.
    AffinePoint ref;
    if (ScalarMulG(k32, ref)) out.point_locked = (ref.x == aff.x && ref.y == aff.y);
    return out;
}

// ============================================================================
// STARK — the STK2 constraint-group evaluator over Fp (the heart of the port).
// Mirrors KgCheckTrace exactly, grouped by activation domain for the composition.
// ============================================================================
namespace {

using stark::Fp;

constexpr uint32_t GG_EVERY  = 0;
constexpr uint32_t GG_CHAIN0 = 1;                 // + j, j=0..29
constexpr uint32_t GG_COMP   = GG_CHAIN0 + 30;    // 31 (ladder role-31 composition)
constexpr uint32_t GG_COPY0  = GG_COMP + 1;       // 32 + j, j=0..30
constexpr uint32_t GG_RO0    = GG_COPY0 + 31;     // 63 + j, j=0..2 (readout chains)
constexpr uint32_t GG_PERIOD = GG_RO0 + 3;        // 66
constexpr uint32_t GG_NUM    = GG_PERIOD + 1;     // 67

//! Coefficient counts (one FS coefficient per constraint instance).
constexpr uint32_t KG_COEFFS_EVERY  = 642 + 17 + 32 + (16 * 9) + 16 + 5 + 1;   // 857
constexpr uint32_t KG_COEFFS_CHAIN  = 33 + 16;                                  // 49
constexpr uint32_t KG_COEFFS_COMP   = 1 + 48 + 48 + 16 + 1;                     // 114
constexpr uint32_t KG_COEFFS_COPY   = NB * NLIMB + NLIMB;                       // 640
constexpr uint32_t KG_COEFFS_RO     = 33 + 16;                                  // 49
constexpr uint32_t KG_NUM_GROUP_COEFFS =
    KG_COEFFS_EVERY + 30 * KG_COEFFS_CHAIN + KG_COEFFS_COMP +
    31 * KG_COEFFS_COPY + 3 * KG_COEFFS_RO + 1;                                 // 22429
// Boundary (public): start acc == O (48), SBL(0)==0 (16), ROLE(0)==0 (1),
// Rx(ro)==Px (16), Ry(ro)==Py (16). The final scalar SBL(ro) is NOT pinned: k is
// the secret witness (only P is public, like secp_air), so bits->scalar is enforced by
// the internal SBL doubling/range constraints + output==P, not a public pin.
constexpr uint32_t KG_NUM_BOUNDARY = 48 + 16 + 1 + 16 + 16;                     // 97

//! Fp constant tables (Fp images of KgConsts + the carry-offset shift constants,
//! matching secp_air's SecpConsts).
struct KgFpConsts {
    Fp p[NLIMB], gx[NLIMB], gy[NLIMB];
    Fp ofsp[KG_CHAIN_POS];
    Fp pow4[8];
    Fp two16, four, twoF;
    Fp carry_k0, carry_mid, carry_last;
    KgFpConsts()
    {
        const KgConsts& C = KGC();
        for (int i = 0; i < NLIMB; ++i) { p[i] = Fp(static_cast<uint64_t>(C.p_limbs[i])); gx[i] = Fp(static_cast<uint64_t>(C.gx_limbs[i])); gy[i] = Fp(static_cast<uint64_t>(C.gy_limbs[i])); }
        for (int k = 0; k < KG_CHAIN_POS; ++k) ofsp[k] = Fp(static_cast<uint64_t>(C.ofsp[k]));
        Fp f = Fp::One();
        for (int t = 0; t < 8; ++t) { pow4[t] = f; f = f * Fp(4); }
        two16 = Fp(1ULL << 16); four = Fp(4); twoF = Fp(2);
        carry_k0 = Fp((1ULL << 16) * static_cast<uint64_t>(KG_CARRY_OFFSET));
        carry_mid = Fp(static_cast<uint64_t>(KG_CARRY_OFFSET) * ((1ULL << 16) - 1));
        carry_last = Fp::Zero() - Fp(static_cast<uint64_t>(KG_CARRY_OFFSET));
    }
};
const KgFpConsts& KFC() { static const KgFpConsts c; return c; }

//! Row view over gathered cur/next Fp cell arrays.
struct FpRow {
    const Fp* cur;
    const Fp* nxt;
    Fp Cur(uint32_t c) const { return cur[c]; }
    Fp Nxt(uint32_t c) const { return nxt[c]; }
};

Fp KgTermFp(const FpRow& v, int bank, int limb)
{
    if (bank == BANK_ONE) return (limb == 0) ? Fp::One() : Fp::Zero();
    return v.cur[bank * NLIMB + limb];
}

//! t[0..32] = ofsp + (sum A)(sum B) - (sum D) over Fp.
void KgOperandSumsFp(const std::vector<Term>& A, const std::vector<Term>& B,
                     const std::vector<Term>& D, const FpRow& v, Fp t[KG_CHAIN_POS])
{
    const KgFpConsts& K = KFC();
    for (int k = 0; k < KG_CHAIN_POS; ++k) t[k] = K.ofsp[k];
    Fp a[NLIMB], b[NLIMB];
    for (int i = 0; i < NLIMB; ++i) { a[i] = Fp::Zero(); b[i] = Fp::Zero(); }
    for (const Term& tm : A) {
        const Fp cf = Fp(static_cast<uint64_t>(tm.coeff < 0 ? -tm.coeff : tm.coeff));
        for (int i = 0; i < NLIMB; ++i) { const Fp c = cf * KgTermFp(v, tm.bank, i); a[i] = tm.coeff < 0 ? a[i] - c : a[i] + c; }
    }
    for (const Term& tm : B) {
        const Fp cf = Fp(static_cast<uint64_t>(tm.coeff < 0 ? -tm.coeff : tm.coeff));
        for (int j = 0; j < NLIMB; ++j) { const Fp c = cf * KgTermFp(v, tm.bank, j); b[j] = tm.coeff < 0 ? b[j] - c : b[j] + c; }
    }
    for (int i = 0; i < NLIMB; ++i)
        for (int j = 0; j < NLIMB; ++j)
            t[i + j] = t[i + j] + a[i] * b[j];
    for (const Term& tm : D) {
        const Fp cf = Fp(static_cast<uint64_t>(tm.coeff < 0 ? -tm.coeff : tm.coeff));
        for (int k = 0; k < NLIMB; ++k) { const Fp c = cf * KgTermFp(v, tm.bank, k); t[k] = tm.coeff < 0 ? t[k] + c : t[k] - c; }
    }
}

//! Evaluate all GG_NUM constraint groups at a row (coefficient-weighted). `C` is
//! the flat coefficient array (KG_NUM_GROUP_COEFFS entries, fixed squeeze order).
void KgEvalGroups(const Fp* C, const FpRow& v, Fp out[GG_NUM])
{
    const KgFpConsts& K = KFC();
    for (uint32_t g = 0; g < GG_NUM; ++g) out[g] = Fp::Zero();
    const Fp one = Fp::One(), two = Fp(2), three = Fp(3);
    size_t ci = 0;

    // ---- G_EVERY ----
    Fp e = Fp::Zero();
    for (uint32_t c = 0; c < KG_CRUMB_COLS; ++c) { const Fp x = v.Cur(KG_COL_FCR + c); e = e + C[ci++] * (x * (x - one) * (x - two) * (x - three)); }
    for (int l = 0; l < 16; ++l) { Fp r = Fp::Zero(); for (int t = 0; t < 8; ++t) r = r + K.pow4[t] * v.Cur(KG_COL_QCR + 8 * l + t); e = e + C[ci++] * (v.Cur(KG_COL_Q + l) - r); }
    { const Fp r = v.Cur(KG_COL_QCR + 128) + K.four * v.Cur(KG_COL_QCR + 129); e = e + C[ci++] * (v.Cur(KG_COL_Q + 16) - r); }
    for (int l = 0; l < KG_NUM_CARRIES; ++l) { Fp r = Fp::Zero(), w = one; for (int t = 0; t < KG_CARRY_CRUMBS; ++t) { r = r + w * v.Cur(KG_COL_CCR + KG_CARRY_CRUMBS * l + t); w = w * K.four; } e = e + C[ci++] * (v.Cur(KG_COL_C + l) - r); }
    for (int l = 0; l < NLIMB; ++l) {
        Fp r = Fp::Zero();
        for (int t = 0; t < 8; ++t) { const Fp x = v.Cur(KG_COL_SBCR + 8 * l + t); e = e + C[ci++] * (x * (x - one) * (x - two) * (x - three)); r = r + K.pow4[t] * x; }
        e = e + C[ci++] * (v.Cur(KG_COL_SBL + l) - r);
    }
    for (int l = 0; l < NLIMB; ++l) { const Fp x = v.Cur(KG_COL_SBC + l); e = e + C[ci++] * (x * (x - one)); }
    for (int b = 0; b < 5; ++b) { const Fp x = v.Cur(KG_COL_RBIT + b); e = e + C[ci++] * (x * (x - one)); }
    { Fp r = Fp::Zero(), w = one; for (int b = 0; b < 5; ++b) { r = r + w * v.Cur(KG_COL_RBIT + b); w = w * two; } e = e + C[ci++] * (v.Cur(KG_COL_ROLE) - r); }
    out[GG_EVERY] = e;

    // ---- G_CHAIN_j (j=0..29) ----
    for (int j = 0; j < KG_NUM_CHAINS; ++j) {
        const KgRole& R = KgRoles()[j];
        Fp t[KG_CHAIN_POS];
        KgOperandSumsFp(R.A, R.B, std::vector<Term>{{1, R.out}}, v, t);
        for (int i = 0; i < KG_Q_LIMBS; ++i) { const Fp qi = v.Cur(KG_COL_Q + i); for (int jj = 0; jj < NLIMB; ++jj) t[i + jj] = t[i + jj] - qi * K.p[jj]; }
        Fp acc = Fp::Zero();
        acc = acc + C[ci++] * (t[0] - K.two16 * v.Cur(KG_COL_C + 0) + K.carry_k0);
        for (int k = 1; k <= 31; ++k) acc = acc + C[ci++] * (t[k] + v.Cur(KG_COL_C + k - 1) - K.two16 * v.Cur(KG_COL_C + k) + K.carry_mid);
        acc = acc + C[ci++] * (t[32] + v.Cur(KG_COL_C + 31) + K.carry_last);
        for (int l = 0; l < NLIMB; ++l) { Fp r = Fp::Zero(); for (int tt = 0; tt < 8; ++tt) r = r + K.pow4[tt] * v.Cur(KG_COL_FCR + 8 * l + tt); acc = acc + C[ci++] * (v.Cur(R.out * NLIMB + l) - r); }
        out[GG_CHAIN0 + j] = acc;
    }

    // ---- G_COMP (ladder role 31) ----
    {
        Fp acc = Fp::Zero();
        const Fp bit = v.Cur(KG_COL_BIT);
        acc = acc + C[ci++] * (bit * bit - bit);
        for (int l = 0; l < NLIMB; ++l) {
            acc = acc + C[ci++] * (v.Cur(B_QX * NLIMB + l) - bit * K.gx[l]);
            acc = acc + C[ci++] * (v.Cur(B_QY * NLIMB + l) - (bit * K.gy[l] + (one - bit) * (l == 0 ? one : Fp::Zero())));
            acc = acc + C[ci++] * (v.Cur(B_QZ * NLIMB + l) - bit * (l == 0 ? one : Fp::Zero()));
        }
        for (int l = 0; l < NLIMB; ++l) {
            acc = acc + C[ci++] * (v.Nxt(B_AX * NLIMB + l) - v.Cur(B_nax * NLIMB + l));
            acc = acc + C[ci++] * (v.Nxt(B_AY * NLIMB + l) - v.Cur(B_nay * NLIMB + l));
            acc = acc + C[ci++] * (v.Nxt(B_AZ * NLIMB + l) - v.Cur(B_naz * NLIMB + l));
        }
        Fp cin = Fp::Zero();
        for (int l = 0; l < NLIMB; ++l) {
            const Fp val = K.twoF * v.Cur(KG_COL_SBL + l) + (l == 0 ? bit : Fp::Zero()) + cin;
            const Fp cout = v.Cur(KG_COL_SBC + l);
            acc = acc + C[ci++] * (val - v.Nxt(KG_COL_SBL + l) - K.two16 * cout);
            cin = cout;
        }
        acc = acc + C[ci++] * v.Cur(KG_COL_SBC + 15);
        out[GG_COMP] = acc;
    }

    // ---- G_COPY_j (j=0..30) ----
    for (int j = 0; j < 31; ++j) {
        Fp acc = Fp::Zero();
        for (int b = 0; b < NB; ++b) for (int l = 0; l < NLIMB; ++l) acc = acc + C[ci++] * (v.Nxt(b * NLIMB + l) - v.Cur(b * NLIMB + l));
        for (int l = 0; l < NLIMB; ++l) acc = acc + C[ci++] * (v.Nxt(KG_COL_SBL + l) - v.Cur(KG_COL_SBL + l));
        out[GG_COPY0 + j] = acc;
    }

    // ---- G_RO_j (j=0..2) ----
    for (int j = 0; j < KG_READOUT_CHAINS; ++j) {
        const KgReadoutRole& R = KgReadoutRoles()[j];
        Fp t[KG_CHAIN_POS];
        KgOperandSumsFp(R.A, R.B, R.D, v, t);
        for (int i = 0; i < KG_Q_LIMBS; ++i) { const Fp qi = v.Cur(KG_COL_Q + i); for (int jj = 0; jj < NLIMB; ++jj) t[i + jj] = t[i + jj] - qi * K.p[jj]; }
        Fp acc = Fp::Zero();
        acc = acc + C[ci++] * (t[0] - K.two16 * v.Cur(KG_COL_C + 0) + K.carry_k0);
        for (int k = 1; k <= 31; ++k) acc = acc + C[ci++] * (t[k] + v.Cur(KG_COL_C + k - 1) - K.two16 * v.Cur(KG_COL_C + k) + K.carry_mid);
        acc = acc + C[ci++] * (t[32] + v.Cur(KG_COL_C + 31) + K.carry_last);
        for (int l = 0; l < NLIMB; ++l) { Fp r = Fp::Zero(); for (int tt = 0; tt < 8; ++tt) r = r + K.pow4[tt] * v.Cur(KG_COL_FCR + 8 * l + tt); acc = acc + C[ci++] * (v.Cur(R.fresh * NLIMB + l) - r); }
        out[GG_RO0 + j] = acc;
    }

    // ---- G_PERIOD (ROLE transition) ----
    {
        Fp e31 = one;
        for (int b = 0; b < 5; ++b) e31 = e31 * v.Cur(KG_COL_RBIT + b);
        const Fp role = v.Cur(KG_COL_ROLE);
        out[GG_PERIOD] = C[ci++] * (v.Nxt(KG_COL_ROLE) - (role + one) * (one - e31));
    }
    assert(ci == KG_NUM_GROUP_COEFFS);
}

//! One boundary constraint (row, col) == expected, weighted by coeff.
struct KgBoundary { uint32_t row; uint32_t col; Fp expected; Fp coeff; };

//! The 97-entry boundary set, in the fixed coefficient order. `px`,`py` are the
//! PUBLIC output point limbs (obligation 1). k is secret -> no SBL(ro) pin.
std::vector<KgBoundary> KgBoundaryPoints(const int64_t px[NLIMB], const int64_t py[NLIMB],
                                         const Fp* bc, uint32_t nsteps)
{
    const uint32_t ro = nsteps * KG_ROWS_PER_STEP;
    std::vector<KgBoundary> out;
    out.reserve(KG_NUM_BOUNDARY);
    size_t bi = 0;
    for (int l = 0; l < NLIMB; ++l) out.push_back({0, static_cast<uint32_t>(B_AX * NLIMB + l), Fp::Zero(), bc[bi++]});
    for (int l = 0; l < NLIMB; ++l) out.push_back({0, static_cast<uint32_t>(B_AY * NLIMB + l), (l == 0 ? Fp::One() : Fp::Zero()), bc[bi++]});
    for (int l = 0; l < NLIMB; ++l) out.push_back({0, static_cast<uint32_t>(B_AZ * NLIMB + l), Fp::Zero(), bc[bi++]});
    for (int l = 0; l < NLIMB; ++l) out.push_back({0, KG_COL_SBL + l, Fp::Zero(), bc[bi++]});
    out.push_back({0, KG_COL_ROLE, Fp::Zero(), bc[bi++]});
    for (int l = 0; l < NLIMB; ++l) out.push_back({ro, static_cast<uint32_t>(B_Rx * NLIMB + l), Fp(static_cast<uint64_t>(px[l])), bc[bi++]});
    for (int l = 0; l < NLIMB; ++l) out.push_back({ro, static_cast<uint32_t>(B_Ry * NLIMB + l), Fp(static_cast<uint64_t>(py[l])), bc[bi++]});
    assert(bi == KG_NUM_BOUNDARY);
    return out;
}

//! Convert the int64 KgTrace to Fp columns (all cells are small non-negative).
std::vector<std::vector<Fp>> KgTraceToFp(const KgTrace& tr)
{
    std::vector<std::vector<Fp>> f(KG_NUM_COLS);
    for (uint32_t c = 0; c < KG_NUM_COLS; ++c) {
        f[c].resize(tr[c].size());
        for (size_t r = 0; r < tr[c].size(); ++r) f[c][r] = Fp(static_cast<uint64_t>(tr[c][r]));
    }
    return f;
}

} // namespace

// Evaluator validation: build the Fp trace and confirm KgEvalGroups (all-ones
// coefficients) VANISHES on exactly the rows each group is active on, plus the
// boundary — i.e. the Fp evaluator matches the native KgCheckTrace. Returns true
// iff the evaluator is faithful.
bool KgStarkGroupsValidate(std::span<const unsigned char> k32, uint32_t nbits)
{
    KgTrace tr; int64_t kpub[NLIMB], px[NLIMB], py[NLIMB]; AffinePoint aff; uint32_t qt; int64_t mc;
    if (!KgBuildFullTrace(k32, nbits, tr, kpub, aff, qt, mc)) return false;
    if (!KgReferencePointLimbs(k32, px, py)) return false;
    const auto f = KgTraceToFp(tr);
    const uint32_t N = (nbits + 1) * KG_ROWS_PER_STEP;
    const uint32_t ro = nbits * KG_ROWS_PER_STEP;

    std::vector<Fp> ones(KG_NUM_GROUP_COEFFS, Fp::One());
    std::vector<Fp> cur(KG_NUM_COLS), nxt(KG_NUM_COLS);
    for (uint32_t r = 0; r < N; ++r) {
        const uint32_t rn = (r + 1) % N;
        for (uint32_t c = 0; c < KG_NUM_COLS; ++c) { cur[c] = f[c][r]; nxt[c] = f[c][rn]; }
        FpRow v{cur.data(), nxt.data()};
        Fp g[GG_NUM];
        KgEvalGroups(ones.data(), v, g);
        if (!g[GG_EVERY].IsZero()) return false;
        const bool readout = (r >= ro);
        const int role = static_cast<int>(tr[KG_COL_ROLE][r]);
        if (r != N - 1 && !g[GG_PERIOD].IsZero()) return false;
        if (role >= 0 && role <= 30 && !g[GG_COPY0 + role].IsZero()) return false;
        if (!readout) {
            if (role < KG_NUM_CHAINS) { if (!g[GG_CHAIN0 + role].IsZero()) return false; }
            else if (role == 31) { if (r != N - 1 && !g[GG_COMP].IsZero()) return false; }
        } else {
            if (role < KG_READOUT_CHAINS && !g[GG_RO0 + role].IsZero()) return false;
        }
    }
    // boundary (unit coeffs)
    std::vector<Fp> bones(KG_NUM_BOUNDARY, Fp::One());
    for (const KgBoundary& bp : KgBoundaryPoints(px, py, bones.data(), nbits))
        if (f[bp.col][bp.row] != bp.expected) return false;
    return true;
}

// ============================================================================
// STARK — prover + verifier (file-local STK2 helpers copied from secp_air; behaviour is kept
// byte-equivalent).
// ============================================================================
namespace {

using stark::FiatShamirChannel;
using stark::FriQueryLayer;
using stark::MerklePath;
using stark::MerkleTree;
using stark::PoseidonHash;
using stark::PoseidonMerkleHash;
using stark::QueryProof;

constexpr uint32_t KG_BLOWUP = secpspike::SECP_BLOWUP_FACTOR;
constexpr uint32_t KG_QUERIES = secpspike::SECP_NUM_QUERIES;
constexpr uint32_t KG_GRINDING = secpspike::SECP_GRINDING_BITS;
constexpr char KG_TRANSCRIPT_TAG[] = "QSAVE/v1/kg-air-stark-transcript";
constexpr size_t KG_MAX_PROOF_BYTES = 1u << 21;
constexpr Fp KG_TWO_INV = Fp::FromRaw(Fp::TWO_INV_RAW);

// ---- FIX A: zero-knowledge trace blinding (ports hkdf_air's DeriveBlindKey +
// BlindColumn). Without it the query/OOD openings of the k-dependent columns
// (SBL, KG_COL_BIT, banks, chains) LEAK the secret scalar k (= the child private
// key in the SEGMENT use). Each committed column's interpolant P_c is masked to
// M_c = P_c + r_c(x)*(x^N - 1), deg(r_c) = KG_BLIND_DEGREE, r_c an HMAC-SHA512 PRF
// stream keyed on the SECRET k (+ the full public statement). x^N-1 vanishes on
// the trace domain H, so M_c|_H = P_c|_H: every constraint AND the verifier are
// UNCHANGED; off H each column opens at 2 OOD + 27 query = 29 points, and
// deg(r_c)+1 = 65 > 29 gives the mask the rank to make the openings uniform.
constexpr uint32_t KG_BLIND_DEGREE = 64;
constexpr uint32_t KG_STARK_MIN_TRACE = 256; // nblocks >= 8; keeps the degree budget
// Budget: the masked DEEP composition degree is dominated by the deg-6 e31 role
// transition over the every-row Z_H group -> deg(Q) = 6*(N+B)+1 - N = 5N+6B+1.
// The FRI low-degree bound is MAX_CONSTRAINT_DEGREE*N = 8N. Assert at the SMALLEST
// trace (256); the margin only grows with N, so no extra FRI layer is ever needed
// and the proof size is unchanged.
static_assert(6u * (KG_STARK_MIN_TRACE + KG_BLIND_DEGREE) + 1u < 9u * KG_STARK_MIN_TRACE,
              "KG_BLIND_DEGREE must keep the masked DEEP composition within the FRI degree bound");

//! Derive the per-proof blinding key from the SECRET scalar k AND the full public
//! statement (the same field set + order AbsorbPreamble feeds Fiat-Shamir), with
//! an independent blind-domain tag. Deterministic/reproducible (a PRF, not a
//! per-proof CSPRNG); hiding is computational under HMAC/SHA-512.
void KgDeriveBlindKey(std::span<const unsigned char> k32, std::span<const unsigned char> binding32,
                      uint32_t N, uint32_t nsteps, const std::array<unsigned char, 64>& point,
                      unsigned char out64[64])
{
    static const char kTag[] = "QSAVE/v1/kg-air-blind/v1";
    CSHA512 h;
    h.Write(reinterpret_cast<const unsigned char*>(kTag), sizeof(kTag) - 1);
    h.Write(binding32.data(), binding32.size());
    const unsigned char nb[8] = {(unsigned char)(N & 0xFF), (unsigned char)((N >> 8) & 0xFF), (unsigned char)((N >> 16) & 0xFF), (unsigned char)((N >> 24) & 0xFF),
                                 (unsigned char)(nsteps & 0xFF), (unsigned char)((nsteps >> 8) & 0xFF), (unsigned char)((nsteps >> 16) & 0xFF), (unsigned char)((nsteps >> 24) & 0xFF)};
    h.Write(nb, 8);
    h.Write(point.data(), point.size());
    h.Write(k32.data(), k32.size()); // secret keying material last
    h.Finalize(out64);
}

//! Mask a committed column's coefficient vector in place (after INTT, before LDE):
//! M_c = P_c + r_c(x)*(x^N - 1), r_c an HMAC-SHA512 PRF stream (per column).
void KgBlindColumn(std::vector<Fp>& coeffs, const unsigned char blind_key[64], uint32_t N, uint32_t col)
{
    const uint32_t B = KG_BLIND_DEGREE;
    std::vector<Fp> rho(B + 1);
    uint32_t produced = 0, counter = 0;
    while (produced <= B) {
        const unsigned char msg[8] = {(unsigned char)(col & 0xFF), (unsigned char)((col >> 8) & 0xFF), (unsigned char)((col >> 16) & 0xFF), (unsigned char)((col >> 24) & 0xFF),
                                      (unsigned char)(counter & 0xFF), (unsigned char)((counter >> 8) & 0xFF), (unsigned char)((counter >> 16) & 0xFF), (unsigned char)((counter >> 24) & 0xFF)};
        unsigned char blk[CHMAC_SHA512::OUTPUT_SIZE];
        CHMAC_SHA512(blind_key, 64).Write(msg, sizeof(msg)).Finalize(blk);
        for (int k = 0; k < 8 && produced <= B; ++k) {
            uint64_t v = 0;
            for (int b = 7; b >= 0; --b) v = (v << 8) | blk[8 * k + b];
            rho[produced++] = Fp(v);
        }
        memory_cleanse(blk, sizeof(blk));
        ++counter;
    }
    coeffs.resize(static_cast<size_t>(N) + B + 1, Fp::Zero());
    for (uint32_t k = 0; k <= B; ++k) { coeffs[k] = coeffs[k] - rho[k]; coeffs[N + k] = rho[k]; }
    memory_cleanse(rho.data(), rho.size() * sizeof(Fp));
}

uint32_t KgLog2(uint64_t n) { uint32_t l = 0; while (n > 1) { n >>= 1; ++l; } return l; }
uint32_t KgCanonicalFriLayers(uint32_t trace_len) { uint32_t l = 0; for (uint32_t t = trace_len; t > 2; t /= 2) ++l; return l; }
bool KgIsPow2(uint32_t n) { return n > 0 && (n & (n - 1)) == 0; }

void KgParallelFor(uint64_t n, uint64_t serial_threshold, const std::function<void(uint64_t, uint64_t)>& fn)
{
    const uint64_t hw = std::max(1u, std::thread::hardware_concurrency());
    const uint64_t workers = std::min<uint64_t>(16, std::min<uint64_t>(hw, n == 0 ? 1 : n));
    if (workers <= 1 || n < serial_threshold) { fn(0, n); return; }
    std::vector<std::thread> threads;
    threads.reserve(workers);
    const uint64_t chunk = (n + workers - 1) / workers;
    for (uint64_t w = 0; w < workers; ++w) {
        const uint64_t begin = w * chunk, end = std::min(n, begin + chunk);
        if (begin >= end) break;
        threads.emplace_back(fn, begin, end);
    }
    for (auto& t : threads) t.join();
}

void KgBatchInverse(std::span<Fp> vals)
{
    if (vals.empty()) return;
    std::vector<Fp> prefix(vals.size());
    Fp acc = Fp::One();
    for (size_t i = 0; i < vals.size(); ++i) { prefix[i] = acc; acc = acc * vals[i]; }
    Fp inv = acc.Inv();
    for (size_t i = vals.size(); i-- > 0;) { const Fp orig = vals[i]; vals[i] = inv * prefix[i]; inv = inv * orig; }
}

MerkleTree KgBuildMerkleParallel(const std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>>& leaves)
{
    MerkleTree tree;
    tree.num_leaves = static_cast<uint32_t>(leaves.size());
    if (tree.num_leaves == 0 || (tree.num_leaves & (tree.num_leaves - 1)) != 0) { tree.num_leaves = 0; return tree; }
    tree.nodes.resize(2 * static_cast<size_t>(tree.num_leaves));
    KgParallelFor(tree.num_leaves, 1u << 14, [&](uint64_t b, uint64_t e) { for (uint64_t i = b; i < e; ++i) tree.nodes[tree.num_leaves + i] = leaves[i]; });
    for (uint32_t level = tree.num_leaves / 2; level >= 1; level /= 2) {
        KgParallelFor(level, 1u << 14, [&](uint64_t b, uint64_t e) { for (uint64_t i = b; i < e; ++i) { const uint64_t k = level + i; tree.nodes[k] = PoseidonMerkleHash(tree.nodes[2 * k], tree.nodes[2 * k + 1]); } });
        if (level == 1) break;
    }
    return tree;
}

bool KgVerifyMerklePath(const std::array<Fp, stark::POSEIDON_CAPACITY>& root, uint64_t index,
                        const std::array<Fp, stark::POSEIDON_CAPACITY>& leaf_hash, const MerklePath& path)
{
    std::array<Fp, stark::POSEIDON_CAPACITY> current = leaf_hash;
    for (size_t i = 0; i < path.siblings.size(); ++i) { if (index & 1) current = PoseidonMerkleHash(path.siblings[i], current); else current = PoseidonMerkleHash(current, path.siblings[i]); index >>= 1; }
    for (int i = 0; i < stark::POSEIDON_CAPACITY; ++i) if (current[i] != root[i]) return false;
    return true;
}

bool KgFriFold(Fp f_x, Fp f_neg_x, Fp x, Fp alpha, Fp& result)
{
    if (x.IsZero()) return false;
    const Fp x_inv = x.Inv();
    const Fp even = (f_x + f_neg_x) * KG_TWO_INV;
    const Fp odd = (f_x - f_neg_x) * KG_TWO_INV * x_inv;
    result = even + alpha * odd;
    return true;
}

bool KgComputeDeepValue(const std::vector<Fp>& trace_at_x, Fp constraint_at_x,
                        const std::vector<std::vector<Fp>>& ood_trace, const std::vector<Fp>& ood_constraint,
                        Fp x, Fp z, Fp z_g, const std::vector<Fp>& alphas, const std::vector<Fp>& betas,
                        const std::vector<Fp>& gammas, Fp& result)
{
    const Fp x_minus_z = x - z, x_minus_zg = x - z_g;
    if (x_minus_z.IsZero() || x_minus_zg.IsZero()) return false;
    const Fp iz = x_minus_z.Inv(), izg = x_minus_zg.Inv();
    result = Fp::Zero();
    if (!ood_trace.empty()) for (size_t i = 0; i < trace_at_x.size() && i < ood_trace[0].size() && i < alphas.size(); ++i) result = result + alphas[i] * (trace_at_x[i] - ood_trace[0][i]) * iz;
    if (ood_trace.size() > 1) for (size_t i = 0; i < trace_at_x.size() && i < ood_trace[1].size() && i < betas.size(); ++i) result = result + betas[i] * (trace_at_x[i] - ood_trace[1][i]) * izg;
    if (!ood_constraint.empty() && !gammas.empty()) result = result + gammas[0] * (constraint_at_x - ood_constraint[0]) * iz;
    return true;
}

bool KgVerifyFRI(const KgStarkProof& proof, const std::vector<Fp>& fri_alphas, const std::vector<uint64_t>& query_indices,
                 const std::vector<Fp>& initial_values, uint64_t domain_size, Fp coset_shift)
{
    const uint32_t nq = proof.num_queries, nl = proof.fri_layers;
    std::vector<uint64_t> idxs = query_indices;
    std::vector<Fp> vals = initial_values;
    uint64_t cur_dom = domain_size;
    Fp g_lde = Fp::RootOfUnity(domain_size), shift = coset_shift;
    for (uint32_t layer = 0; layer < nl; ++layer) {
        const Fp alpha = fri_alphas[layer];
        const uint64_t half = cur_dom / 2;
        for (uint32_t q = 0; q < nq; ++q) {
            if (q >= proof.queries.size() || layer >= proof.queries[q].fri_layers.size()) return false;
            const FriQueryLayer& fq = proof.queries[q].fri_layers[layer];
            const uint64_t idx = idxs[q];
            if (fq.value != vals[q]) return false;
            const Fp f_at = vals[q], f_sib = fq.sibling_value;
            const uint64_t small = idx % half;
            const Fp x = shift * g_lde.Pow(small);
            Fp f_x, f_neg_x;
            if (idx < half) { f_x = f_at; f_neg_x = f_sib; } else { f_x = f_sib; f_neg_x = f_at; }
            Fp pair[2] = {f_x, f_neg_x};
            const auto leaf = PoseidonHash(pair, 2);
            if (layer >= proof.fri_commitments.size()) return false;
            if (!KgVerifyMerklePath(proof.fri_commitments[layer], small, leaf, fq.path)) return false;
            Fp folded;
            if (!KgFriFold(f_x, f_neg_x, x, alpha, folded)) return false;
            vals[q] = folded; idxs[q] = small;
        }
        g_lde = g_lde * g_lde; shift = shift * shift; cur_dom = half;
    }
    for (uint32_t q = 0; q < nq; ++q) { const Fp x = g_lde.Pow(idxs[q]); if (vals[q] != stark::EvaluatePolynomial(proof.fri_final_coeffs, x)) return false; }
    return true;
}

void KgWriteU8(std::vector<unsigned char>& o, uint8_t v) { o.push_back(v); }
void KgWriteU32(std::vector<unsigned char>& o, uint32_t v) { for (int i = 0; i < 4; ++i) o.push_back((v >> (8 * i)) & 0xFF); }
void KgWriteU64(std::vector<unsigned char>& o, uint64_t v) { for (int i = 0; i < 8; ++i) o.push_back((v >> (8 * i)) & 0xFF); }
void KgWriteFp(std::vector<unsigned char>& o, Fp v) { unsigned char b[8]; v.Serialize(b); o.insert(o.end(), b, b + 8); }
void KgWriteDigest(std::vector<unsigned char>& o, const std::array<Fp, stark::POSEIDON_CAPACITY>& d) { for (int i = 0; i < stark::POSEIDON_CAPACITY; ++i) KgWriteFp(o, d[i]); }
void KgWritePath(std::vector<unsigned char>& o, const MerklePath& p) { for (const auto& s : p.siblings) KgWriteDigest(o, s); }

class KgReader {
    const unsigned char* m_d; size_t m_n, m_p{0};
public:
    explicit KgReader(std::span<const unsigned char> d) : m_d(d.data()), m_n(d.size()) {}
    bool Has(size_t n) const { return n <= m_n - m_p; }
    size_t Remaining() const { return m_n - m_p; }
    bool Bytes(unsigned char* o, size_t n) { if (!Has(n)) return false; std::memcpy(o, m_d + m_p, n); m_p += n; return true; }
    bool U8(uint8_t& o) { if (!Has(1)) return false; o = m_d[m_p++]; return true; }
    bool U32(uint32_t& o) { if (!Has(4)) return false; o = 0; for (int i = 3; i >= 0; --i) o = (o << 8) | m_d[m_p + i]; m_p += 4; return true; }
    bool U64(uint64_t& o) { if (!Has(8)) return false; o = 0; for (int i = 7; i >= 0; --i) o = (o << 8) | m_d[m_p + i]; m_p += 8; return true; }
    bool Fpv(Fp& o) { if (!Has(8)) return false; unsigned char b[8]; std::memcpy(b, m_d + m_p, 8); m_p += 8; return Fp::Deserialize(b, o); }
    bool Digest(std::array<Fp, stark::POSEIDON_CAPACITY>& o) { for (int i = 0; i < stark::POSEIDON_CAPACITY; ++i) if (!Fpv(o[i])) return false; return true; }
    bool Path(MerklePath& p, uint32_t depth) { p.siblings.resize(depth); for (uint32_t i = 0; i < depth; ++i) if (!Digest(p.siblings[i])) return false; return true; }
};

void KgAbsorbPreamble(FiatShamirChannel& ch, std::span<const unsigned char> binding32, uint32_t N,
                      uint32_t nsteps, const std::array<unsigned char, 64>& point)
{
    ch.Absorb(reinterpret_cast<const unsigned char*>(KG_TRANSCRIPT_TAG), sizeof(KG_TRANSCRIPT_TAG) - 1);
    ch.Absorb(binding32.data(), binding32.size());
    unsigned char buf[8] = {(unsigned char)(N & 0xFF), (unsigned char)((N >> 8) & 0xFF), (unsigned char)((N >> 16) & 0xFF), (unsigned char)((N >> 24) & 0xFF),
                            (unsigned char)(nsteps & 0xFF), (unsigned char)((nsteps >> 8) & 0xFF), (unsigned char)((nsteps >> 16) & 0xFF), (unsigned char)((nsteps >> 24) & 0xFF)};
    ch.Absorb(buf, 8);
    ch.Absorb(point.data(), point.size());
}

//! Squeeze the flat group + boundary coefficients (fixed order).
void KgSqueezeCoeffs(FiatShamirChannel& ch, std::vector<Fp>& gc, std::vector<Fp>& bc)
{
    gc.resize(KG_NUM_GROUP_COEFFS);
    bc.resize(KG_NUM_BOUNDARY);
    for (auto& v : gc) v = ch.SqueezeField();
    for (auto& v : bc) v = ch.SqueezeField();
}

bool KgValidateParams(const KgStarkProof& p)
{
    if (!KgIsPow2(p.trace_length) || p.trace_length < 64 || p.trace_length > (1u << 20)) return false;
    if (p.num_columns != KG_NUM_COLS) return false;
    if (p.blowup_factor != KG_BLOWUP || p.num_queries != KG_QUERIES) return false;
    if (p.fri_layers == 0 || p.fri_layers != KgCanonicalFriLayers(p.trace_length)) return false;
    if (p.nsteps == 0 || (p.nsteps + 1) * KG_ROWS_PER_STEP != p.trace_length) return false;
    const U256 p256{{0xFFFFFFFEFFFFFC2FULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL}};
    const U256 px = secpspike::U256FromBytesBE(std::span<const unsigned char>(p.point.data(), 32));
    const U256 py = secpspike::U256FromBytesBE(std::span<const unsigned char>(p.point.data() + 32, 32));
    auto lt = [](const U256& a, const U256& b) { for (int i = 3; i >= 0; --i) if (a.w[i] != b.w[i]) return a.w[i] < b.w[i]; return false; };
    return lt(px, p256) && lt(py, p256);
}

} // namespace

uint64_t KgStarkProofExactLength(uint32_t trace_length) { return KgStarkProofBytes(trace_length); }

//! Core prover; `blind` gates the zero-knowledge masking (true on every
//! production path; false only for the TEST-ONLY k-recovery demonstration).
std::vector<unsigned char> ProveKgStarkCore(std::span<const unsigned char> k32, uint32_t nbits,
                                            std::span<const unsigned char> binding32,
                                            std::array<unsigned char, 64>& point_out, bool blind)
{
    if (binding32.size() != 32) return {};
    const uint32_t nblocks = nbits + 1;
    if (!KgIsPow2(nblocks)) return {}; // trace length must be a power of two
    const uint32_t N = nblocks * KG_ROWS_PER_STEP;
    if (!KgIsPow2(N) || N < KG_STARK_MIN_TRACE) return {}; // keep the blind degree budget

    // ----- Build + gate the trace. -----
    KgTrace itr; int64_t kpub[NLIMB], px[NLIMB], py[NLIMB]; AffinePoint aff; uint32_t qt; int64_t mc;
    if (!KgBuildFullTrace(k32, nbits, itr, kpub, aff, qt, mc)) return {};
    if (!KgReferencePointLimbs(k32, px, py)) return {};
    if (!KgCheckTrace(itr, nbits, kpub, px, py)) return {};
    secpspike::U256ToBytesBE(aff.x, point_out.data());
    secpspike::U256ToBytesBE(aff.y, point_out.data() + 32);

    std::vector<std::vector<Fp>> trace = KgTraceToFp(itr);
    const uint32_t FRI_LAYERS = KgCanonicalFriLayers(N);
    const uint64_t LDE = static_cast<uint64_t>(N) * KG_BLOWUP;
    const uint32_t ro = nbits * KG_ROWS_PER_STEP;

    // ----- Interpolate + (FIX A) blind + LDE (column-parallel). -----
    unsigned char blind_key[64] = {0};
    if (blind) KgDeriveBlindKey(k32, binding32, N, nbits, point_out, blind_key);
    const Fp omega_trace = Fp::RootOfUnity(N);
    const Fp coset_shift = Fp(Fp::GENERATOR);
    std::vector<std::vector<Fp>> trace_polys(KG_NUM_COLS), lde(KG_NUM_COLS);
    KgParallelFor(KG_NUM_COLS, 2, [&](uint64_t cb, uint64_t ce) {
        for (uint64_t c = cb; c < ce; ++c) {
            trace_polys[c] = trace[c];
            stark::INTT(trace_polys[c], omega_trace);
            if (blind) KgBlindColumn(trace_polys[c], blind_key, N, static_cast<uint32_t>(c));
            lde[c] = stark::EvaluateOnCoset(trace_polys[c], static_cast<uint32_t>(LDE), coset_shift);
        }
    });
    memory_cleanse(blind_key, sizeof(blind_key));

    // ----- Trace commitment. -----
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> tleaves(LDE);
    KgParallelFor(LDE, 1u << 14, [&](uint64_t b, uint64_t e) {
        std::vector<Fp> row(KG_NUM_COLS);
        for (uint64_t i = b; i < e; ++i) { for (uint32_t c = 0; c < KG_NUM_COLS; ++c) row[c] = lde[c][i]; tleaves[i] = PoseidonHash(row.data(), KG_NUM_COLS); }
    });
    MerkleTree trace_tree = KgBuildMerkleParallel(tleaves);
    tleaves.clear(); tleaves.shrink_to_fit();

    // ----- FS: preamble, trace root, coefficients. -----
    FiatShamirChannel channel;
    KgAbsorbPreamble(channel, binding32, N, nbits, point_out);
    channel.AbsorbDigest(trace_tree.Root());
    std::vector<Fp> gc, bc;
    KgSqueezeCoeffs(channel, gc, bc);
    const std::vector<KgBoundary> boundary = KgBoundaryPoints(px, py, bc.data(), nbits);

    // ----- Vanishing-poly inverses + exclusion points. -----
    const Fp omega_lde = Fp::RootOfUnity(LDE);
    const uint32_t RP = KG_ROWS_PER_STEP * KG_BLOWUP;
    std::vector<Fp> zh_inv(KG_BLOWUP);
    std::vector<std::vector<Fp>> zj_inv(KG_ROWS_PER_STEP, std::vector<Fp>(RP));
    {
        const Fp shift_n = coset_shift.Pow(N), w_n = omega_lde.Pow(N);
        Fp a = shift_n;
        for (uint32_t k = 0; k < KG_BLOWUP; ++k) { zh_inv[k] = a - Fp::One(); a = a * w_n; }
        KgBatchInverse(zh_inv);
        const Fp shift_n32 = coset_shift.Pow(N / KG_ROWS_PER_STEP), w_n32 = omega_lde.Pow(N / KG_ROWS_PER_STEP);
        for (uint32_t j = 0; j < KG_ROWS_PER_STEP; ++j) {
            const Fp cj = omega_trace.Pow((static_cast<uint64_t>(j) * N) / KG_ROWS_PER_STEP);
            Fp b = shift_n32;
            for (uint32_t k = 0; k < RP; ++k) { zj_inv[j][k] = b - cj; b = b * w_n32; }
            KgBatchInverse(zj_inv[j]);
        }
    }
    std::array<Fp, KG_ROWS_PER_STEP> w_ro; // exclusion points w^{ro+j}
    for (uint32_t j = 0; j < KG_ROWS_PER_STEP; ++j) w_ro[j] = omega_trace.Pow(ro + j);
    const Fp w_last = omega_trace.Pow(N - 1);
    // Distinct denominator rows for readout chains + boundaries: {0, ro, ro+1, ro+2}.
    const uint32_t denom_rows[4] = {0, ro, ro + 1, ro + 2};

    // ----- Constraint composition on the LDE coset. -----
    std::vector<Fp> constraint_lde(LDE, Fp::Zero());
    {
        constexpr uint64_t CH = 1u << 14;
        const uint64_t nch = (LDE + CH - 1) / CH;
        KgParallelFor(nch, 1, [&](uint64_t cb, uint64_t ce) {
            std::vector<Fp> cur(KG_NUM_COLS), nxt(KG_NUM_COLS);
            std::array<std::vector<Fp>, 4> den; for (auto& d : den) d.resize(CH);
            for (uint64_t chunk = cb; chunk < ce; ++chunk) {
                const uint64_t begin = chunk * CH, end = std::min(LDE, begin + CH), n = end - begin;
                Fp x = coset_shift * omega_lde.Pow(begin);
                std::vector<Fp> xs(n);
                for (uint64_t j = 0; j < n; ++j) { xs[j] = x; x = x * omega_lde; }
                for (int d = 0; d < 4; ++d) { for (uint64_t j = 0; j < n; ++j) den[d][j] = xs[j] - omega_trace.Pow(denom_rows[d]); KgBatchInverse(std::span<Fp>(den[d].data(), n)); }
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j, ni = (i + KG_BLOWUP) % LDE;
                    for (uint32_t c = 0; c < KG_NUM_COLS; ++c) { cur[c] = lde[c][i]; nxt[c] = lde[c][ni]; }
                    FpRow v{cur.data(), nxt.data()};
                    Fp g[GG_NUM];
                    KgEvalGroups(gc.data(), v, g);
                    Fp val = g[GG_EVERY] * zh_inv[i % KG_BLOWUP];
                    for (uint32_t r = 0; r < KG_NUM_CHAINS; ++r) val = val + g[GG_CHAIN0 + r] * (xs[j] - w_ro[r]) * zj_inv[r][i % RP];
                    val = val + g[GG_COMP] * (xs[j] - w_ro[31]) * zj_inv[31][i % RP];
                    for (uint32_t r = 0; r < 31; ++r) val = val + g[GG_COPY0 + r] * zj_inv[r][i % RP];
                    for (uint32_t r = 0; r < KG_READOUT_CHAINS; ++r) val = val + g[GG_RO0 + r] * den[1 + r][j]; // 1/(x - w^{ro+r})
                    val = val + g[GG_PERIOD] * (xs[j] - w_last) * zh_inv[i % KG_BLOWUP];
                    for (const KgBoundary& bp : boundary) { const int d = (bp.row == 0) ? 0 : 1; val = val + bp.coeff * (lde[bp.col][i] - bp.expected) * den[d][j]; }
                    constraint_lde[i] = val;
                }
            }
        });
    }

    // ----- Constraint commitment. -----
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> cleaves(LDE);
    KgParallelFor(LDE, 1u << 14, [&](uint64_t b, uint64_t e) { for (uint64_t i = b; i < e; ++i) cleaves[i] = PoseidonHash(&constraint_lde[i], 1); });
    MerkleTree constraint_tree = KgBuildMerkleParallel(cleaves);
    cleaves.clear(); cleaves.shrink_to_fit();
    channel.AbsorbDigest(constraint_tree.Root());
    const Fp z = channel.SqueezeField();
    const Fp z_g = z * omega_trace;

    // ----- OOD evaluations. -----
    std::vector<std::vector<Fp>> ood_trace(2, std::vector<Fp>(KG_NUM_COLS));
    KgParallelFor(KG_NUM_COLS, 2, [&](uint64_t cb, uint64_t ce) { for (uint64_t c = cb; c < ce; ++c) { ood_trace[0][c] = stark::EvaluatePolynomial(trace_polys[c], z); ood_trace[1][c] = stark::EvaluatePolynomial(trace_polys[c], z_g); } });
    std::vector<Fp> cc = constraint_lde; stark::INTT(cc, omega_lde);
    { const Fp sinv = coset_shift.Inv(); Fp sp = Fp::One(); for (uint64_t i = 0; i < LDE; ++i) { cc[i] = cc[i] * sp; sp = sp * sinv; } }
    const Fp ood_constraint = stark::EvaluatePolynomial(cc, z);
    cc.clear(); cc.shrink_to_fit();
    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < KG_NUM_COLS; ++c) channel.AbsorbFp(ood_trace[f][c]);
    channel.AbsorbFp(ood_constraint);

    // ----- DEEP composition. -----
    std::vector<Fp> alphas(KG_NUM_COLS), betas(KG_NUM_COLS);
    for (auto& v : alphas) v = channel.SqueezeField();
    for (auto& v : betas) v = channel.SqueezeField();
    const Fp gamma = channel.SqueezeField();
    std::vector<Fp> deep(LDE, Fp::Zero());
    {
        constexpr uint64_t CH = 1u << 15;
        const uint64_t nch = (LDE + CH - 1) / CH;
        KgParallelFor(nch, 1, [&](uint64_t cb, uint64_t ce) {
            std::vector<Fp> dz(CH), dzg(CH);
            for (uint64_t chunk = cb; chunk < ce; ++chunk) {
                const uint64_t begin = chunk * CH, end = std::min(LDE, begin + CH), n = end - begin;
                Fp x = coset_shift * omega_lde.Pow(begin);
                bool ok = true;
                for (uint64_t j = 0; j < n; ++j) { dz[j] = x - z; dzg[j] = x - z_g; if (dz[j].IsZero() || dzg[j].IsZero()) ok = false; x = x * omega_lde; }
                if (!ok) continue;
                KgBatchInverse(std::span<Fp>(dz.data(), n)); KgBatchInverse(std::span<Fp>(dzg.data(), n));
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j; Fp val = Fp::Zero();
                    for (uint32_t c = 0; c < KG_NUM_COLS; ++c) { val = val + alphas[c] * (lde[c][i] - ood_trace[0][c]) * dz[j]; val = val + betas[c] * (lde[c][i] - ood_trace[1][c]) * dzg[j]; }
                    val = val + gamma * (constraint_lde[i] - ood_constraint) * dz[j];
                    deep[i] = val;
                }
            }
        });
    }

    // ----- FRI. -----
    std::vector<Fp> cur_evals = std::move(deep);
    uint64_t cur_size = LDE; Fp fri_shift = coset_shift, fri_g = omega_lde;
    std::vector<MerkleTree> fri_trees; std::vector<std::vector<Fp>> fri_layer_evals; std::vector<Fp> fri_alphas;
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> fri_roots;
    fri_layer_evals.push_back(cur_evals);
    for (uint32_t layer = 0; layer < FRI_LAYERS; ++layer) {
        const uint64_t half = cur_size / 2;
        std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> pl(half);
        KgParallelFor(half, 1u << 14, [&](uint64_t b, uint64_t e) { for (uint64_t j = b; j < e; ++j) { Fp pr[2] = {cur_evals[j], cur_evals[j + half]}; pl[j] = PoseidonHash(pr, 2); } });
        fri_trees.push_back(KgBuildMerkleParallel(pl));
        fri_roots.push_back(fri_trees.back().Root());
        channel.AbsorbDigest(fri_roots.back());
        const Fp alpha = channel.SqueezeField();
        fri_alphas.push_back(alpha);
        std::vector<Fp> next(half);
        const Fp fsi = fri_shift.Inv(), fgi = fri_g.Inv();
        KgParallelFor(half, 1u << 14, [&](uint64_t b, uint64_t e) { Fp xi = fsi * fgi.Pow(b); for (uint64_t j = b; j < e; ++j) { const Fp fx = cur_evals[j], fnx = cur_evals[j + half]; const Fp ev = (fx + fnx) * KG_TWO_INV; const Fp od = (fx - fnx) * KG_TWO_INV * xi; next[j] = ev + alpha * od; xi = xi * fgi; } });
        fri_layer_evals.push_back(next); cur_evals = std::move(next); cur_size = half; fri_g = fri_g * fri_g; fri_shift = fri_shift * fri_shift;
    }
    uint32_t final_len = 0;
    if (!stark::FinalFriPolynomialLength(static_cast<uint32_t>(cur_size), KG_BLOWUP, final_len)) return {};
    std::vector<Fp> fri_final = cur_evals; stark::INTT(fri_final, Fp::RootOfUnity(cur_size));
    for (uint32_t i = 0; i < final_len; ++i) channel.AbsorbFp(fri_final[i]);

    // ----- Grinding + queries. -----
    uint64_t nonce = 0; while (channel.GrindingZeroBits(nonce) < KG_GRINDING) ++nonce; channel.AbsorbGrindingNonce(nonce);
    std::vector<uint64_t> qidx; qidx.reserve(KG_QUERIES);
    while (qidx.size() < KG_QUERIES) { const uint64_t idx = channel.SqueezeIndex(LDE); bool dup = false; for (uint64_t p : qidx) if (p == idx) { dup = true; break; } if (!dup) qidx.push_back(idx); }

    // ----- Serialize. -----
    std::vector<unsigned char> proof; proof.reserve(KgStarkProofBytes(N));
    for (uint8_t b : KG_PROOF_MAGIC) proof.push_back(b);
    KgWriteU8(proof, KG_PROOF_VERSION);
    KgWriteU32(proof, N); KgWriteU32(proof, KG_NUM_COLS); KgWriteU32(proof, KG_BLOWUP); KgWriteU32(proof, KG_QUERIES); KgWriteU32(proof, FRI_LAYERS); KgWriteU32(proof, nbits);
    KgWriteU64(proof, nonce);
    proof.insert(proof.end(), point_out.begin(), point_out.end());
    KgWriteDigest(proof, trace_tree.Root()); KgWriteDigest(proof, constraint_tree.Root());
    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < KG_NUM_COLS; ++c) KgWriteFp(proof, ood_trace[f][c]);
    KgWriteFp(proof, ood_constraint);
    for (uint32_t i = 0; i < FRI_LAYERS; ++i) KgWriteDigest(proof, fri_roots[i]);
    for (uint32_t i = 0; i < final_len; ++i) KgWriteFp(proof, fri_final[i]);
    for (uint32_t q = 0; q < KG_QUERIES; ++q) {
        const uint64_t idx = qidx[q];
        for (uint32_t c = 0; c < KG_NUM_COLS; ++c) KgWriteFp(proof, lde[c][idx]);
        KgWritePath(proof, trace_tree.GetPath(static_cast<uint32_t>(idx)));
        KgWriteFp(proof, constraint_lde[idx]);
        KgWritePath(proof, constraint_tree.GetPath(static_cast<uint32_t>(idx)));
        uint64_t fi = idx, fd = LDE;
        for (uint32_t layer = 0; layer < FRI_LAYERS; ++layer) { const uint64_t half = fd / 2, sib = (fi < half) ? fi + half : fi - half; KgWriteFp(proof, fri_layer_evals[layer][fi]); KgWriteFp(proof, fri_layer_evals[layer][sib]); KgWritePath(proof, fri_trees[layer].GetPath(static_cast<uint32_t>(fi % half))); fi = fi % half; fd = half; }
    }
    for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    for (auto& poly : trace_polys) memory_cleanse(poly.data(), poly.size() * sizeof(Fp));
    for (auto& col : lde) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    return proof;
}

std::vector<unsigned char> ProveKgStark(std::span<const unsigned char> k32, uint32_t nbits,
                                        std::span<const unsigned char> binding32,
                                        std::array<unsigned char, 64>& point_out)
{
    return ProveKgStarkCore(k32, nbits, binding32, point_out, /*blind=*/true);
}

std::vector<unsigned char> ProveKgStarkUnblinded_TESTONLY(std::span<const unsigned char> k32, uint32_t nbits,
                                                          std::span<const unsigned char> binding32,
                                                          std::array<unsigned char, 64>& point_out)
{
    return ProveKgStarkCore(k32, nbits, binding32, point_out, /*blind=*/false);
}

bool DeserializeKgProof(std::span<const unsigned char> data, KgStarkProof& proof)
{
    if (data.size() > KG_MAX_PROOF_BYTES || data.size() < 37 + 64) return false;
    KgReader r(data);
    unsigned char magic[4]; if (!r.Bytes(magic, 4) || std::memcmp(magic, KG_PROOF_MAGIC, 4) != 0) return false;
    uint8_t ver; if (!r.U8(ver) || ver != KG_PROOF_VERSION) return false;
    if (!r.U32(proof.trace_length) || !r.U32(proof.num_columns) || !r.U32(proof.blowup_factor) || !r.U32(proof.num_queries) || !r.U32(proof.fri_layers) || !r.U32(proof.nsteps) || !r.U64(proof.grinding_nonce)) return false;
    if (!r.Bytes(proof.point.data(), proof.point.size())) return false;
    if (!KgValidateParams(proof)) return false;
    if (data.size() != KgStarkProofBytes(proof.trace_length)) return false;
    if (!r.Digest(proof.trace_commitment) || !r.Digest(proof.constraint_commitment)) return false;
    proof.ood_trace_evals.assign(2, std::vector<Fp>(proof.num_columns));
    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < proof.num_columns; ++c) if (!r.Fpv(proof.ood_trace_evals[f][c])) return false;
    proof.ood_constraint_evals.assign(1, Fp::Zero());
    if (!r.Fpv(proof.ood_constraint_evals[0])) return false;
    proof.fri_commitments.resize(proof.fri_layers);
    for (uint32_t i = 0; i < proof.fri_layers; ++i) if (!r.Digest(proof.fri_commitments[i])) return false;
    const uint64_t lde = static_cast<uint64_t>(proof.trace_length) * proof.blowup_factor;
    uint32_t fd = 0; if (!stark::FinalFriDomainSize(static_cast<uint32_t>(lde), proof.fri_layers, fd)) return false;
    uint32_t fl = 0; if (!stark::FinalFriPolynomialLength(fd, proof.blowup_factor, fl)) return false;
    proof.fri_final_coeffs.resize(fl);
    for (uint32_t i = 0; i < fl; ++i) if (!r.Fpv(proof.fri_final_coeffs[i])) return false;
    const uint32_t depth = KgLog2(lde);
    proof.queries.resize(proof.num_queries);
    for (uint32_t q = 0; q < proof.num_queries; ++q) {
        QueryProof& qp = proof.queries[q];
        qp.trace_values.resize(proof.num_columns);
        for (uint32_t c = 0; c < proof.num_columns; ++c) if (!r.Fpv(qp.trace_values[c])) return false;
        if (!r.Path(qp.trace_path, depth)) return false;
        if (!r.Fpv(qp.constraint_value)) return false;
        if (!r.Path(qp.constraint_path, depth)) return false;
        qp.fri_layers.resize(proof.fri_layers);
        uint32_t fdp = depth;
        for (uint32_t layer = 0; layer < proof.fri_layers; ++layer) { FriQueryLayer& fq = qp.fri_layers[layer]; if (!r.Fpv(fq.value) || !r.Fpv(fq.sibling_value)) return false; fdp = (fdp > 1) ? fdp - 1 : 0; if (!r.Path(fq.path, fdp)) return false; }
    }
    return r.Remaining() == 0;
}

bool VerifyKgProofCore(const KgStarkProof& proof, std::span<const unsigned char> binding32)
{
    if (!KgValidateParams(proof) || binding32.size() != 32) return false;
    if (proof.queries.size() != proof.num_queries || proof.ood_trace_evals.size() != 2 || proof.ood_constraint_evals.size() != 1) return false;
    for (const auto& f : proof.ood_trace_evals) if (f.size() != proof.num_columns) return false;
    if (proof.fri_commitments.size() != proof.fri_layers) return false;
    const uint32_t N = proof.trace_length, nsteps = proof.nsteps, ro = nsteps * KG_ROWS_PER_STEP;

    // Public P -> limbs (only P is in the journal; k is the secret witness).
    int64_t px[NLIMB], py[NLIMB];
    {
        const U256 pxv = secpspike::U256FromBytesBE(std::span<const unsigned char>(proof.point.data(), 32));
        const U256 pyv = secpspike::U256FromBytesBE(std::span<const unsigned char>(proof.point.data() + 32, 32));
        KgToLimbs(pxv, px); KgToLimbs(pyv, py);
    }

    FiatShamirChannel channel;
    KgAbsorbPreamble(channel, binding32, N, nsteps, proof.point);
    channel.AbsorbDigest(proof.trace_commitment);
    std::vector<Fp> gc, bc; KgSqueezeCoeffs(channel, gc, bc);
    std::vector<KgBoundary> boundary = KgBoundaryPoints(px, py, bc.data(), nsteps);

    channel.AbsorbDigest(proof.constraint_commitment);
    const Fp z = channel.SqueezeField();
    const Fp g = Fp::RootOfUnity(N);
    const Fp z_g = z * g;
    for (const auto& f : proof.ood_trace_evals) for (const Fp& v : f) channel.AbsorbFp(v);
    channel.AbsorbFp(proof.ood_constraint_evals[0]);

    // ----- OOD composition identity. -----
    {
        FpRow v{proof.ood_trace_evals[0].data(), proof.ood_trace_evals[1].data()};
        Fp grp[GG_NUM]; KgEvalGroups(gc.data(), v, grp);
        const Fp zh = z.Pow(N) - Fp::One(); if (zh.IsZero()) return false;
        const Fp zh_i = zh.Inv();
        const Fp z_n32 = z.Pow(N / KG_ROWS_PER_STEP);
        std::array<Fp, KG_ROWS_PER_STEP> zj_i;
        for (uint32_t j = 0; j < KG_ROWS_PER_STEP; ++j) { const Fp cj = g.Pow((static_cast<uint64_t>(j) * N) / KG_ROWS_PER_STEP); const Fp zr = z_n32 - cj; if (zr.IsZero()) return false; zj_i[j] = zr.Inv(); }
        std::array<Fp, KG_ROWS_PER_STEP> w_ro; for (uint32_t j = 0; j < KG_ROWS_PER_STEP; ++j) w_ro[j] = g.Pow(ro + j);
        const Fp w_last = g.Pow(N - 1);
        Fp expected = grp[GG_EVERY] * zh_i;
        for (uint32_t r = 0; r < KG_NUM_CHAINS; ++r) expected = expected + grp[GG_CHAIN0 + r] * (z - w_ro[r]) * zj_i[r];
        expected = expected + grp[GG_COMP] * (z - w_ro[31]) * zj_i[31];
        for (uint32_t r = 0; r < 31; ++r) expected = expected + grp[GG_COPY0 + r] * zj_i[r];
        for (uint32_t r = 0; r < KG_READOUT_CHAINS; ++r) { const Fp d = z - w_ro[r]; if (d.IsZero()) return false; expected = expected + grp[GG_RO0 + r] * d.Inv(); }
        expected = expected + grp[GG_PERIOD] * (z - w_last) * zh_i;
        for (const KgBoundary& bp : boundary) {
            const Fp d = z - g.Pow(bp.row); if (d.IsZero()) return false;
            expected = expected + bp.coeff * (proof.ood_trace_evals[0][bp.col] - bp.expected) * d.Inv();
        }
        if (expected != proof.ood_constraint_evals[0]) return false;
    }

    // ----- DEEP + FRI + grinding + queries. -----
    std::vector<Fp> alphas, betas, gammas;
    for (uint32_t i = 0; i < proof.num_columns; ++i) alphas.push_back(channel.SqueezeField());
    for (uint32_t i = 0; i < proof.num_columns; ++i) betas.push_back(channel.SqueezeField());
    gammas.push_back(channel.SqueezeField());
    std::vector<Fp> fri_alphas;
    for (uint32_t i = 0; i < proof.fri_layers; ++i) { channel.AbsorbDigest(proof.fri_commitments[i]); fri_alphas.push_back(channel.SqueezeField()); }
    for (const Fp& c : proof.fri_final_coeffs) channel.AbsorbFp(c);
    if (channel.GrindingZeroBits(proof.grinding_nonce) < KG_GRINDING) return false;
    channel.AbsorbGrindingNonce(proof.grinding_nonce);
    const uint64_t lde = static_cast<uint64_t>(N) * proof.blowup_factor;
    const Fp g_lde = Fp::RootOfUnity(lde), coset_shift = Fp(Fp::GENERATOR);
    if (lde <= proof.num_queries) return false;
    std::vector<uint64_t> qidx;
    while (qidx.size() < proof.num_queries) { const uint64_t idx = channel.SqueezeIndex(lde); bool dup = false; for (uint64_t p : qidx) if (p == idx) { dup = true; break; } if (!dup) qidx.push_back(idx); }
    std::vector<Fp> deep_vals;
    for (uint32_t q = 0; q < proof.num_queries; ++q) {
        const QueryProof& qp = proof.queries[q]; const uint64_t idx = qidx[q];
        if (qp.trace_values.size() != proof.num_columns) return false;
        const auto tl = PoseidonHash(qp.trace_values.data(), qp.trace_values.size());
        if (!KgVerifyMerklePath(proof.trace_commitment, idx, tl, qp.trace_path)) return false;
        const auto cl = PoseidonHash(&qp.constraint_value, 1);
        if (!KgVerifyMerklePath(proof.constraint_commitment, idx, cl, qp.constraint_path)) return false;
        const Fp x = coset_shift * g_lde.Pow(idx);
        Fp dv; if (!KgComputeDeepValue(qp.trace_values, qp.constraint_value, proof.ood_trace_evals, proof.ood_constraint_evals, x, z, z_g, alphas, betas, gammas, dv)) return false;
        deep_vals.push_back(dv);
    }
    return KgVerifyFRI(proof, fri_alphas, qidx, deep_vals, lde, coset_shift);
}

bool KgOodQueryPoints_TESTONLY(const KgStarkProof& proof, std::span<const unsigned char> binding32,
                               KgOodQueryPoints& out)
{
    if (!KgValidateParams(proof) || binding32.size() != 32) return false;
    const uint32_t N = proof.trace_length, nsteps = proof.nsteps;
    FiatShamirChannel channel;
    KgAbsorbPreamble(channel, binding32, N, nsteps, proof.point);
    channel.AbsorbDigest(proof.trace_commitment);
    std::vector<Fp> gc, bc; KgSqueezeCoeffs(channel, gc, bc);
    channel.AbsorbDigest(proof.constraint_commitment);
    out.z = channel.SqueezeField();
    out.z_g = out.z * Fp::RootOfUnity(N);
    for (const auto& f : proof.ood_trace_evals) for (const Fp& v : f) channel.AbsorbFp(v);
    channel.AbsorbFp(proof.ood_constraint_evals[0]);
    for (uint32_t i = 0; i < proof.num_columns; ++i) channel.SqueezeField(); // alphas
    for (uint32_t i = 0; i < proof.num_columns; ++i) channel.SqueezeField(); // betas
    channel.SqueezeField();                                                  // gamma
    for (uint32_t i = 0; i < proof.fri_layers; ++i) { channel.AbsorbDigest(proof.fri_commitments[i]); channel.SqueezeField(); }
    for (const Fp& c : proof.fri_final_coeffs) channel.AbsorbFp(c);
    if (channel.GrindingZeroBits(proof.grinding_nonce) < KG_GRINDING) return false;
    channel.AbsorbGrindingNonce(proof.grinding_nonce);
    const uint64_t lde = static_cast<uint64_t>(N) * proof.blowup_factor;
    const Fp g_lde = Fp::RootOfUnity(lde), coset_shift = Fp(Fp::GENERATOR);
    std::vector<uint64_t> qidx;
    while (qidx.size() < proof.num_queries) { const uint64_t idx = channel.SqueezeIndex(lde); bool dup = false; for (uint64_t p : qidx) if (p == idx) { dup = true; break; } if (!dup) qidx.push_back(idx); }
    out.query_x.clear();
    for (uint64_t idx : qidx) out.query_x.push_back(coset_shift * g_lde.Pow(idx));
    return true;
}

// ============================================================================
// Measurement / projection — derived from secp_air's measured baseline and the
// exact RCB chain accounting. Methodology (all anchors are MEASURED secp_air numbers
// from secp_air.h, 8 Aug 2026; Mac17,6, 18 cores, RelWithDebInfo):
//
//   secp_air baseline: 4096 rows x 820 cols, proof 352,241 B, prove ~114 s.
//     820 cols = 178 non-crumb (8 register banks x 16 = 128, bit 1, q' 17,
//     carries 32) + 642 shared crumb columns (FCR 128 + QCR 130 + CCR 384).
//     "50.3% of the proof is 27 x 820-column openings" -> opening ≈ 177,120 B,
//     the rest (FRI/Merkle/OOD ≈ 175,121 B) grows only with log(rows).
//
//   secp_air processes 511 bit-steps at 8 rows/step (affine, always-add, 7 chains +
//   1 select) because the 2^BITS blinding avoids infinity. COMPLETE formulas
//   start from O (representable) so they process the scalar's OWN 256 bits with
//   NO blinding, but each step is heavier:
//     RCB complete add (Alg 7): 12 full non-native mults (each = one carry
//       chain, exactly secp_air's chain gadget) + 2 const (b3) folds (linear).
//     RCB complete double (Alg 9): 8 full mults + 1 const fold.
//     -> 20 chains/step + a 3-coordinate (X:Y:Z) bit select. secp_air tiled 8 rows/
//        step; 20 chains + selects tile to the next power of two, 32 rows/step.
//     rows = 256 steps x 32 = 8192 (2^13): 4x rows/step but half the steps ->
//       ~2x secp_air's rows.
//     cols: register banks grow from 8 (128) to ~16 (256) for the projective
//       accumulator (X:Y:Z), the reused RCB temps (t0..t4, X3,Y3,Z3) and the
//       selected addend; the 642 crumb + 50 (bit/q'/carry) columns are per-row
//       and unchanged -> ≈ 256 + 642 + 50 = 948 cols.
//   proof: opening part scales with cols (948/820), the rest ~x1.05 (one more
//     FRI layer). prove: scales with cells (super-linear NTT), ~2.4x.
//
//   COMPOSED trace: one k*G (8192 x 948) folded with the hardened CKD
//     (1024 x 1441) in ONE STK2 trace: rows = max = 8192, cols = 948 + 1441 =
//     2389 (both circuits' columns coexist, each live in its row range).
//   SEGMENT alternative: independent hardened-CKD proof (461,695 B measured) +
//     this k*G proof, linked by a public boundary (2 proofs).
// ============================================================================

EcCompleteProjection GetEcCompleteProjection()
{
    EcCompleteProjection p{};
    // per-step chain accounting (exact from the RCB algorithms above)
    p.add_chains = 12;      // Alg 7 full mults
    p.double_chains = 8;    // Alg 9 full mults
    p.select_ops = 3;       // (X:Y:Z) bit-conditional select
    p.chains_per_step = p.add_chains + p.double_chains; // 20
    p.rows_per_step = 32;   // 20 chains + selects + readout, next power of two

    // secp_air measured baseline
    p.a5_columns = 820;
    p.a5_rows = 4096;
    p.a5_proof_bytes = 352241;
    p.a5_prove_seconds = 114;

    // projected complete-formula k*G AIR (256-bit)
    p.columns = 256 /*register banks*/ + 642 /*crumbs*/ + 50 /*bit+q'+carries*/; // 948
    p.rows = 256 * p.rows_per_step; // 8192
    p.cells = static_cast<uint64_t>(p.rows) * p.columns;

    // proof: secp_air opening (50.3% of 352,241 ≈ 177,120) scales with columns; the
    // remainder (≈ 175,121) grows only ~1 FRI layer (x1.05).
    const double a5_open = 177120.0, a5_rest = 175121.0;
    p.proof_bytes = static_cast<uint32_t>(a5_open * (double)p.columns / (double)p.a5_columns
                                          + a5_rest * 1.05);
    // prove: scale with cells (NTT is ~n log n; use a linear-in-cells lower bound
    // with a small super-linear factor).
    const double cell_ratio = (double)p.cells / (double)(p.a5_rows * p.a5_columns);
    p.prove_seconds = static_cast<uint32_t>(p.a5_prove_seconds * cell_ratio * 1.05);

    // composed trace (k*G + CKD in one trace)
    p.composed_columns = p.columns + 1441; // + hardened-CKD columns
    p.composed_rows = p.rows;              // max(8192, 1024) = 8192
    p.composed_cells = static_cast<uint64_t>(p.composed_rows) * p.composed_columns;
    p.composed_proof_bytes = static_cast<uint32_t>(a5_open * (double)p.composed_columns / (double)p.a5_columns
                                                   + a5_rest * 1.05);

    // segment alternative
    p.segment_ckd_proof_bytes = 461695; // measured (hardened-CKD proof)
    p.segment_kg_proof_bytes = p.proof_bytes;
    p.segment_total_bytes = p.segment_ckd_proof_bytes + p.segment_kg_proof_bytes;
    return p;
}

// ============================================================================
// In-circuit gadget — the Poseidon C_k COMMITMENT arithmetized ON the
// k*G AIR (seg-1). Additive: the existing k*G trace/constraints/boundary
// are UNTOUCHED. The gadget adds a 24-column x 32-row Poseidon sub-trace (12 STATE
// + 12 (state+RC)^7 SBOX lanes) plus the C_k journal field and its input/output
// bindings — the SAME shape and arithmetic as the post-swap commit_air AIR.
//
// FAITHFUL REUSE: the permutation IS commit_air's Poseidon AIR — SAME round
// constants (stark::LoadRoundConstants), MDS (stark::LoadMDSMatrix), x^7 S-box,
// 4-full/22-partial/4-full schedule, length-domain-sep and FED transition —
// mirrored cell-for-cell and cross-checked at runtime against BOTH
// stark::PoseidonHash and ComputeCk() (== AuthorityCommitment). No blind lanes.
// The 8 rate lanes at row 0 are bound to pack8_BE(SBL_final),
// the k*G AIR's no-slack scalar register (line 966/993), so the gadget hashes
// SBL_final DIRECTLY (condition #1).
// ============================================================================
namespace {

// Blessed Poseidon-sponge AIR parameters (IDENTICAL to commit_air: rate 8 /
// capacity 4, 30 rounds = 4 full / 22 partial / 4 full, x^7, RC every lane).
constexpr uint32_t CK_WIDTH     = stark::POSEIDON_WIDTH;                      // 12
constexpr uint32_t CK_TROUNDS   = stark::POSEIDON_TOTAL_ROUNDS;              // 30
constexpr uint32_t CK_HALFF     = stark::POSEIDON_HALF_FULL;                 // 4
constexpr uint32_t CK_ROWS      = 32;              // 30 round states + output + inert tail (pow2)
constexpr uint32_t CK_NUM_COLS  = 2 * stark::POSEIDON_WIDTH;                 // 24 (STATE 12 + SBOX 12)
constexpr uint32_t CK_COL_STATE = 0;
constexpr uint32_t CK_COL_SBOX  = stark::POSEIDON_WIDTH;
constexpr uint32_t CK_OUT_ROW   = CK_TROUNDS;      // 30 (the sponge-output row; == commit_air N-2)

bool KgCkIsFullRound(uint32_t r) { return r < CK_HALFF || r >= CK_TROUNDS - CK_HALFF; }

const std::array<stark::Fp, stark::POSEIDON_TOTAL_ROUNDS * stark::POSEIDON_WIDTH>& KgCkRC()
{
    static const auto rc = stark::LoadRoundConstants();
    return rc;
}
const std::array<stark::Fp, stark::POSEIDON_WIDTH * stark::POSEIDON_WIDTH>& KgCkMDS()
{
    static const auto mds = stark::LoadMDSMatrix();
    return mds;
}

//! pack8_BE(SBL_final): rate lane i (0..7) == the i-th BIG-endian 32-bit limb of
//! the scalar == SBL[2(7-i)] + 2^16 * SBL[2(7-i)+1] (SBL is 16 LSB-first 16-bit
//! limbs). IDENTICAL to AuthorityCommitment/BytesToLimbs8's packing (byte-parity
//! cross-checked at runtime vs ComputeCk). This linear map of the SBL register
//! cells IS condition #1's no-slack input tie — the gadget hashes SBL directly.
std::array<stark::Fp, 8> KgCkPack8FromSbl(const int64_t sbl[NLIMB])
{
    using stark::Fp;
    const Fp w16 = Fp(uint64_t(1) << 16);
    std::array<Fp, 8> out{};
    for (uint32_t i = 0; i < 8; ++i) {
        const uint32_t w = 7 - i; // LSW-first 32-bit word index
        out[i] = Fp(static_cast<uint64_t>(sbl[2 * w])) + w16 * Fp(static_cast<uint64_t>(sbl[2 * w + 1]));
    }
    return out;
}

//! Input state entering round 0: [pack8(SBL) in rate lanes 0..7; capacity 8..10 = 0;
//! lane 11 = length 8]. The SAME layout AuthorityCommitment feeds stark::PoseidonHash.
std::array<stark::Fp, CK_WIDTH> KgCkInputState(const int64_t sbl[NLIMB])
{
    using stark::Fp;
    std::array<Fp, CK_WIDTH> st{};
    const std::array<Fp, 8> limbs = KgCkPack8FromSbl(sbl);
    for (int i = 0; i < 8; ++i) st[i] = limbs[i];
    st[11] = Fp(static_cast<uint64_t>(8)); // length-domain-separation
    return st;
}

//! Build the 24-col x 32-row Poseidon C_k sub-trace, mirroring commit_air::BuildTrace
//! cell-for-cell: RC add, (state+RC)^7 SBOX helper, FED transition (lane 0 always
//! S-boxed; lanes 1..11 S-boxed on full rounds, linear pass-through on partial),
//! inert tail. Writes C_k (LE serialization of the row-30 output lanes 0..3).
//! Cross-checks stark::PoseidonHash — fail-closed on any divergence.
bool KgCkBuildSubTrace(const int64_t sbl[NLIMB], std::vector<std::vector<stark::Fp>>& sub,
                       unsigned char ck_out[32])
{
    using stark::Fp;
    const auto& rc = KgCkRC();
    const auto& mds = KgCkMDS();
    sub.assign(CK_NUM_COLS, std::vector<Fp>(CK_ROWS, Fp::Zero()));
    std::array<Fp, CK_WIDTH> st = KgCkInputState(sbl);
    for (uint32_t row = 0; row < CK_ROWS; ++row) {
        if (row > CK_TROUNDS) { // inert tail (row 31): STATE + SBOX pinned to 0
            for (uint32_t i = 0; i < CK_WIDTH; ++i) { sub[CK_COL_STATE + i][row] = Fp::Zero(); sub[CK_COL_SBOX + i][row] = Fp::Zero(); }
            continue;
        }
        const bool is_round = row < CK_TROUNDS;
        const bool is_full = is_round && KgCkIsFullRound(row);
        std::array<Fp, CK_WIDTH> arc{}, sb{};
        for (uint32_t i = 0; i < CK_WIDTH; ++i) {
            sub[CK_COL_STATE + i][row] = st[i];
            const Fp rc_i = is_round ? rc[row * CK_WIDTH + i] : Fp::Zero();
            arc[i] = st[i] + rc_i;
            sb[i] = arc[i].PowSeven();
            sub[CK_COL_SBOX + i][row] = sb[i];
        }
        if (is_round) {
            std::array<Fp, CK_WIDTH> ns{};
            for (uint32_t i = 0; i < CK_WIDTH; ++i) {
                Fp acc = Fp::Zero();
                for (uint32_t j = 0; j < CK_WIDTH; ++j) {
                    const Fp fed = (j == 0) ? sb[0] : (is_full ? sb[j] : arc[j]);
                    acc = acc + mds[i * CK_WIDTH + j] * fed;
                }
                ns[i] = acc;
            }
            st = ns;
        }
    }
    for (int i = 0; i < 4; ++i) st[i].Serialize(ck_out + 8 * i); // st == row-30 output
    // ground-truth cross-lock against the shared sponge.
    std::array<Fp, 8> input = KgCkPack8FromSbl(sbl);
    const std::array<Fp, 4> ref = stark::PoseidonHash(input.data(), 8);
    for (int i = 0; i < 4; ++i) if (ref[i] != st[i]) return false;
    return true;
}

//! In-circuit Poseidon round constraints (mirror commit_air's EmitConstraints):
//! local SBOX[i] == (STATE[i]+RC_r[i])^7 every row; FED transition (selRound-gated)
//! next.STATE[i] == sum_j MDS[i][j]*FED[j]. All == 0.
bool KgCkRoundsHold(const std::vector<std::vector<stark::Fp>>& sub)
{
    using stark::Fp;
    const auto& rc = KgCkRC();
    const auto& mds = KgCkMDS();
    for (uint32_t r = 0; r < CK_ROWS; ++r) {
        const uint32_t rn = (r + 1) % CK_ROWS;
        const bool is_round = r < CK_TROUNDS;
        const bool is_full = is_round && KgCkIsFullRound(r);
        for (uint32_t i = 0; i < CK_WIDTH; ++i) {
            const Fp rc_i = is_round ? rc[r * CK_WIDTH + i] : Fp::Zero();
            if (sub[CK_COL_SBOX + i][r] != (sub[CK_COL_STATE + i][r] + rc_i).PowSeven()) return false;
        }
        if (is_round) {
            for (uint32_t i = 0; i < CK_WIDTH; ++i) {
                Fp acc = Fp::Zero();
                for (uint32_t j = 0; j < CK_WIDTH; ++j) {
                    Fp fed;
                    if (j == 0) fed = sub[CK_COL_SBOX + 0][r];
                    else { const Fp arc = sub[CK_COL_STATE + j][r] + rc[r * CK_WIDTH + j]; fed = is_full ? sub[CK_COL_SBOX + j][r] : arc; }
                    acc = acc + mds[i * CK_WIDTH + j] * fed;
                }
                if (sub[CK_COL_STATE + i][rn] != acc) return false;
            }
        }
    }
    return true;
}

//! Per-gadget flags. `sbl_commit` seeds the Poseidon input (what C_k commits);
//! `sbl_bind` is the k*G AIR's ACTUAL SBL that condition #1 binds the input to. In
//! the honest path they are equal; the recomposition-slack negative feeds A != B.
struct KgCkFlags {
    bool built{false}, rounds_ok{false}, input_bound{false}, output_bound{false};
    std::array<unsigned char, 32> ck{};
};

KgCkFlags KgCkEvaluate(const int64_t sbl_commit[NLIMB], const int64_t sbl_bind[NLIMB])
{
    using stark::Fp;
    KgCkFlags f{};
    std::vector<std::vector<Fp>> sub;
    unsigned char ck[32];
    if (!KgCkBuildSubTrace(sbl_commit, sub, ck)) return f;
    f.built = true;
    std::copy(ck, ck + 32, f.ck.begin());

    f.rounds_ok = KgCkRoundsHold(sub);

    // #1 input-binding against the k*G AIR's ACTUAL SBL (sbl_bind): row0 rate lanes
    // 0..7 == pack8_BE(SBL_bind), capacity 8..10 == 0, length lane 11 == 8. A
    // committed input for a scalar != SBL_bind fails here (recomposition-slack).
    const std::array<Fp, 8> expect = KgCkPack8FromSbl(sbl_bind);
    bool in_ok = true;
    for (uint32_t i = 0; i < 8; ++i) if (sub[CK_COL_STATE + i][0] != expect[i]) in_ok = false;
    for (uint32_t i = 8; i < 11; ++i) if (!sub[CK_COL_STATE + i][0].IsZero()) in_ok = false;
    if (sub[CK_COL_STATE + 11][0] != Fp(static_cast<uint64_t>(8))) in_ok = false;
    f.input_bound = in_ok;

    // #3 C_k output-boundary: row30 STATE[0..3] == fp4(journal C_k) (Poseidon
    // OUTPUT, not a free field) + the inert-tail zeroing (row31 STATE all zero).
    bool outb = true;
    for (int i = 0; i < 4; ++i) {
        Fp jf;
        if (!Fp::Deserialize(ck + 8 * i, jf) || sub[CK_COL_STATE + i][CK_OUT_ROW] != jf) outb = false;
    }
    for (uint32_t i = 0; i < CK_WIDTH; ++i) if (!sub[CK_COL_STATE + i][CK_ROWS - 1].IsZero()) outb = false;
    f.output_bound = outb;
    return f;
}

} // namespace

ScalarCkGadget CkGadgetOverScalar(std::span<const unsigned char> k_commit32,
                                  std::span<const unsigned char> k_bind32)
{
    ScalarCkGadget out{};
    if (k_commit32.size() != 32 || k_bind32.size() != 32) return out;
    int64_t sbl_commit[NLIMB], sbl_bind[NLIMB];
    KgToLimbs(secpspike::U256FromBytesBE(k_commit32), sbl_commit);
    KgToLimbs(secpspike::U256FromBytesBE(k_bind32), sbl_bind);
    const KgCkFlags f = KgCkEvaluate(sbl_commit, sbl_bind);
    out.built = f.built;
    out.ck = f.ck;
    out.rounds_ok = f.rounds_ok;
    out.input_bound = f.input_bound;
    out.output_bound = f.output_bound;
    out.input_lanes = KgCkPack8FromSbl(sbl_commit);
    return out;
}

KgCkGadgetCheck KgSegmentCkNativeCheck(std::span<const unsigned char> k32, uint32_t nbits)
{
    KgCkGadgetCheck out{};
    out.added_columns = CK_NUM_COLS;
    out.added_rows = CK_ROWS;
    out.nsteps = nbits;
    if (k32.size() != 32) return out;

    KgTrace tr; int64_t kpub[NLIMB], px[NLIMB], py[NLIMB]; AffinePoint aff; uint32_t qt; int64_t mc;
    if (!KgBuildFullTrace(k32, nbits, tr, kpub, aff, qt, mc)) return out;
    if (!KgReferencePointLimbs(k32, px, py)) return out;

    // #0 the EXISTING k*G AIR is untouched and still native-green.
    out.kg_check_passed = KgCheckTrace(tr, nbits, kpub, px, py);

    // Read the no-slack scalar register at the readout row (SBL_final == k limbs).
    // The gadget hashes THESE SBL cells directly.
    const uint32_t ro = nbits * KG_ROWS_PER_STEP;
    int64_t sbl[NLIMB];
    for (int l = 0; l < NLIMB; ++l) sbl[l] = tr[KG_COL_SBL + l][ro];

    const KgCkFlags f = KgCkEvaluate(sbl, sbl); // honest path: commit == bind
    out.built = f.built;
    out.ck = f.ck;
    out.ck_rounds_ok = f.rounds_ok;
    out.input_bound = f.input_bound;
    out.ck_output_bound = f.output_bound;

    // #4 canonical uniqueness: SBL_final < n.
    out.sbl_lt_n = ScalarLtN(k32);

    // independent ground truth: journal C_k == ComputeCk(k32) == AuthorityCommitment.
    out.ck_matches_ref = f.built && (out.ck == ComputeCk(k32));
    return out;
}

bool KgCkRecompositionSlackRejected(std::span<const unsigned char> k_air,
                                    std::span<const unsigned char> k_commit,
                                    uint32_t nbits)
{
    if (k_air.size() != 32 || k_commit.size() != 32) return false;

    // 1) Build the k*G trace for k_air: KG_COL_SBL accumulates scalar B == k_air.
    KgTrace tr; int64_t kpub[NLIMB], px[NLIMB], py[NLIMB]; AffinePoint aff; uint32_t qt; int64_t mc;
    if (!KgBuildFullTrace(k_air, nbits, tr, kpub, aff, qt, mc)) return false;
    if (!KgReferencePointLimbs(k_air, px, py)) return false;
    if (!KgCheckTrace(tr, nbits, kpub, px, py)) return false; // the k*G trace itself must be valid
    const uint32_t ro = nbits * KG_ROWS_PER_STEP;
    int64_t sbl_air[NLIMB];
    for (int l = 0; l < NLIMB; ++l) sbl_air[l] = tr[KG_COL_SBL + l][ro];

    // 2) Commit the Poseidon input to scalar A == k_commit (the attacker's pin).
    int64_t sbl_commit[NLIMB];
    KgToLimbs(secpspike::U256FromBytesBE(k_commit), sbl_commit);

    // 3) Bind the in-circuit input to the k*G AIR's ACTUAL SBL (== B). A != B makes
    //    condition #1 (input-binding) FAIL -> the gadget rejects. Require rejection.
    const KgCkFlags f = KgCkEvaluate(sbl_commit, sbl_air);
    if (!f.built) return false;
    return !f.input_bound; // true == correctly rejected the recomposition slack
}

// ============================================================================
// Read-only composition surface for the Composite Leaf STARK.
// ============================================================================
uint32_t KgNumGroupCoeffs() { return KG_NUM_GROUP_COEFFS; }
uint32_t KgNumInitBoundary() { return KG_NUM_BOUNDARY - 2 * NLIMB; } // 97 - 32 = 65
uint32_t KgColFcr() { return KG_COL_FCR; }
uint32_t KgColSbl() { return KG_COL_SBL; }

bool KgBuildLeafTraceFp(std::span<const unsigned char> k32, uint32_t nbits,
                        std::vector<std::vector<Fp>>& trace_fp, AffinePoint& aff_out)
{
    KgTrace tr;
    int64_t kpub[NLIMB], px[NLIMB], py[NLIMB];
    uint32_t qt = 0;
    int64_t mc = 0;
    if (!KgBuildFullTrace(k32, nbits, tr, kpub, aff_out, qt, mc)) return false;
    if (!KgReferencePointLimbs(k32, px, py)) return false;
    if (!KgCheckTrace(tr, nbits, kpub, px, py)) return false;
    trace_fp = KgTraceToFp(tr);
    return true;
}

void KgAccumulateLeafCompositionLde(const std::vector<std::vector<Fp>>& lde,
                                    uint32_t col_offset, uint32_t nbits, uint32_t blowup,
                                    Fp coset_shift, const Fp* gc, const Fp* bc_init,
                                    std::vector<Fp>& constraint_lde)
{
    const uint32_t N = (nbits + 1) * KG_ROWS_PER_STEP;
    const uint32_t ro = nbits * KG_ROWS_PER_STEP;
    const uint64_t LDE = static_cast<uint64_t>(N) * blowup;
    const Fp omega_trace = Fp::RootOfUnity(N);
    const Fp omega_lde = Fp::RootOfUnity(LDE);
    const uint32_t RP = blowup * KG_ROWS_PER_STEP;

    std::vector<Fp> zh_inv(blowup);
    std::array<std::vector<Fp>, KG_ROWS_PER_STEP> zj_inv;
    for (auto& v : zj_inv) v.resize(RP);
    {
        const Fp shift_n = coset_shift.Pow(N), w_n = omega_lde.Pow(N);
        Fp a = shift_n;
        for (uint32_t k = 0; k < blowup; ++k) { zh_inv[k] = a - Fp::One(); a = a * w_n; }
        KgBatchInverse(zh_inv);
        const Fp shift_n32 = coset_shift.Pow(N / KG_ROWS_PER_STEP), w_n32 = omega_lde.Pow(N / KG_ROWS_PER_STEP);
        for (uint32_t j = 0; j < KG_ROWS_PER_STEP; ++j) {
            const Fp cj = omega_trace.Pow((static_cast<uint64_t>(j) * N) / KG_ROWS_PER_STEP);
            Fp b = shift_n32;
            for (uint32_t k = 0; k < RP; ++k) { zj_inv[j][k] = b - cj; b = b * w_n32; }
            KgBatchInverse(zj_inv[j]);
        }
    }
    std::array<Fp, KG_ROWS_PER_STEP> w_ro;
    for (uint32_t j = 0; j < KG_ROWS_PER_STEP; ++j) w_ro[j] = omega_trace.Pow(ro + j);
    const Fp w_last = omega_trace.Pow(N - 1);
    const uint32_t denom_rows[4] = {0, ro, ro + 1, ro + 2};

    const int64_t zlimbs[NLIMB] = {0};
    std::vector<Fp> bc_full(KG_NUM_BOUNDARY, Fp::Zero());
    for (uint32_t i = 0; i < KgNumInitBoundary(); ++i) bc_full[i] = bc_init[i];
    std::vector<KgBoundary> boundary = KgBoundaryPoints(zlimbs, zlimbs, bc_full.data(), nbits);
    boundary.resize(KgNumInitBoundary()); // drop the 32 public px/py pins

    constexpr uint64_t CH = 1u << 14;
    const uint64_t nch = (LDE + CH - 1) / CH;
    KgParallelFor(nch, 1, [&](uint64_t cb, uint64_t ce) {
        std::vector<Fp> cur(KG_NUM_COLS), nxt(KG_NUM_COLS);
        std::array<std::vector<Fp>, 4> den;
        for (auto& d : den) d.resize(CH);
        for (uint64_t chunk = cb; chunk < ce; ++chunk) {
            const uint64_t begin = chunk * CH, end = std::min(LDE, begin + CH), n = end - begin;
            Fp x = coset_shift * omega_lde.Pow(begin);
            std::vector<Fp> xs(n);
            for (uint64_t j = 0; j < n; ++j) { xs[j] = x; x = x * omega_lde; }
            for (int d = 0; d < 4; ++d) {
                for (uint64_t j = 0; j < n; ++j) den[d][j] = xs[j] - omega_trace.Pow(denom_rows[d]);
                KgBatchInverse(std::span<Fp>(den[d].data(), n));
            }
            for (uint64_t j = 0; j < n; ++j) {
                const uint64_t i = begin + j, ni = (i + blowup) % LDE;
                for (uint32_t c = 0; c < KG_NUM_COLS; ++c) {
                    cur[c] = lde[col_offset + c][i];
                    nxt[c] = lde[col_offset + c][ni];
                }
                FpRow v{cur.data(), nxt.data()};
                Fp g[GG_NUM];
                KgEvalGroups(gc, v, g);
                Fp val = g[GG_EVERY] * zh_inv[i % blowup];
                for (uint32_t r = 0; r < KG_NUM_CHAINS; ++r) val = val + g[GG_CHAIN0 + r] * (xs[j] - w_ro[r]) * zj_inv[r][i % RP];
                val = val + g[GG_COMP] * (xs[j] - w_ro[31]) * zj_inv[31][i % RP];
                for (uint32_t r = 0; r < 31; ++r) val = val + g[GG_COPY0 + r] * zj_inv[r][i % RP];
                for (uint32_t r = 0; r < KG_READOUT_CHAINS; ++r) val = val + g[GG_RO0 + r] * den[1 + r][j];
                val = val + g[GG_PERIOD] * (xs[j] - w_last) * zh_inv[i % blowup];
                for (const KgBoundary& bp : boundary) val = val + bp.coeff * (lde[col_offset + bp.col][i] - bp.expected) * den[0][j];
                constraint_lde[i] = constraint_lde[i] + val;
            }
        }
    });
}

bool KgEvalLeafCompositionOod(const Fp* ood0, const Fp* ood1, uint32_t nbits, Fp z,
                              const Fp* gc, const Fp* bc_init, Fp& out)
{
    const uint32_t N = (nbits + 1) * KG_ROWS_PER_STEP;
    const uint32_t ro = nbits * KG_ROWS_PER_STEP;
    const Fp g = Fp::RootOfUnity(N);
    FpRow v{ood0, ood1};
    Fp grp[GG_NUM];
    KgEvalGroups(gc, v, grp);
    const Fp zh = z.Pow(N) - Fp::One();
    if (zh.IsZero()) return false;
    const Fp zh_i = zh.Inv();
    const Fp z_n32 = z.Pow(N / KG_ROWS_PER_STEP);
    std::array<Fp, KG_ROWS_PER_STEP> zj_i;
    for (uint32_t j = 0; j < KG_ROWS_PER_STEP; ++j) {
        const Fp cj = g.Pow((static_cast<uint64_t>(j) * N) / KG_ROWS_PER_STEP);
        const Fp zr = z_n32 - cj;
        if (zr.IsZero()) return false;
        zj_i[j] = zr.Inv();
    }
    std::array<Fp, KG_ROWS_PER_STEP> w_ro;
    for (uint32_t j = 0; j < KG_ROWS_PER_STEP; ++j) w_ro[j] = g.Pow(ro + j);
    const Fp w_last = g.Pow(N - 1);
    Fp expected = grp[GG_EVERY] * zh_i;
    for (uint32_t r = 0; r < KG_NUM_CHAINS; ++r) expected = expected + grp[GG_CHAIN0 + r] * (z - w_ro[r]) * zj_i[r];
    expected = expected + grp[GG_COMP] * (z - w_ro[31]) * zj_i[31];
    for (uint32_t r = 0; r < 31; ++r) expected = expected + grp[GG_COPY0 + r] * zj_i[r];
    for (uint32_t r = 0; r < KG_READOUT_CHAINS; ++r) {
        const Fp d = z - w_ro[r];
        if (d.IsZero()) return false;
        expected = expected + grp[GG_RO0 + r] * d.Inv();
    }
    expected = expected + grp[GG_PERIOD] * (z - w_last) * zh_i;
    const int64_t zlimbs[NLIMB] = {0};
    std::vector<Fp> bc_full(KG_NUM_BOUNDARY, Fp::Zero());
    for (uint32_t i = 0; i < KgNumInitBoundary(); ++i) bc_full[i] = bc_init[i];
    std::vector<KgBoundary> boundary = KgBoundaryPoints(zlimbs, zlimbs, bc_full.data(), nbits);
    boundary.resize(KgNumInitBoundary());
    const Fp d0 = z - Fp::One();
    if (d0.IsZero()) return false;
    const Fp d0_i = d0.Inv();
    for (const KgBoundary& bp : boundary) expected = expected + bp.coeff * (ood0[bp.col] - bp.expected) * d0_i;
    out = expected;
    return true;
}

} // namespace QSAVE::seedproof::eccomplete
