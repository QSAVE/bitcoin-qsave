// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE measurement spike — in-circuit secp256k1 k*G over Goldilocks,
// prover + verifier in the STK2 machinery. See secp_air.h for the AIR.
//
// RELATION TO THE STK2 FILES: the Merkle-path / FRI-fold / DEEP / reader /
// parallel helpers below are deliberate LOCAL COPIES of the STK2 prover's
// file-static helpers. Each proof format carries its own copies. Keep
// behaviour byte-equivalent.

#include <consensus/qsave/seedproof/secp_air.h>

#include <consensus/qsave/stark/merkle.h>
#include <consensus/qsave/stark/ntt.h>
#include <consensus/qsave/stark/transcript.h>

#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstring>
#include <functional>
#include <thread>
#include <vector>

namespace QSAVE::seedproof::secpspike {

using stark::Fp;
using stark::FiatShamirChannel;
using stark::FriQueryLayer;
using stark::MerklePath;
using stark::MerkleTree;
using stark::PoseidonHash;
using stark::PoseidonMerkleHash;
using stark::QueryProof;

namespace {

// ============================================================================
// Shared constants
// ============================================================================

//! Transcript domain tag (three-layer separation from STK2 transcripts).
constexpr char TRANSCRIPT_TAG[] = "QSAVE/v1/secp-air-spike-transcript";

//! Absolute pre-parse size cap (production shape is ~350 KB).
constexpr size_t SECP_MAX_PROOF_BYTES = 1u << 20;

constexpr uint64_t SECP_C_SMALL = 0x1000003D1ULL; //!< 2^256 - p256 = 2^32 + 977

bool IsPow2(uint32_t n) { return n > 0 && (n & (n - 1)) == 0; }

uint32_t Log2Exact(uint64_t n)
{
    uint32_t l = 0;
    while (n > 1) { n >>= 1; ++l; }
    return l;
}

uint32_t CanonicalFriLayers(uint32_t trace_len)
{
    uint32_t layers = 0;
    for (uint32_t t = trace_len; t > 2; t /= 2) ++layers;
    return layers;
}

// ----- Constraint-family sizes (see secp_air.h column map) -----
constexpr uint32_t NUM_CRUMB_COLS = 128 + 130 + 384; // FCR + QCR + CCR = 642
constexpr uint32_t NUM_ROLES = 8;
constexpr uint32_t NUM_CHAIN_ROLES = 7;

//! Copy schedule: (bank base column, role r) means "next.bank = cur.bank" on
//! rows == r (mod 8). Liveness-derived; see the role table in secp_air.h.
struct CopyInst {
    uint32_t bank;
    uint32_t role;
};
constexpr CopyInst COPY_SCHEDULE[] = {
    {COL_X, 0}, {COL_X, 1}, {COL_X, 2}, {COL_X, 3}, {COL_X, 4}, {COL_X, 5}, {COL_X, 6},
    {COL_Y, 0}, {COL_Y, 1}, {COL_Y, 2}, {COL_Y, 3}, {COL_Y, 4}, {COL_Y, 5}, {COL_Y, 6},
    {COL_L, 0}, {COL_L, 1}, {COL_L, 4}, {COL_L, 5},
    {COL_I, 3},
    {COL_X3, 1}, {COL_X3, 2}, {COL_X3, 3}, {COL_X3, 4}, {COL_X3, 5}, {COL_X3, 6},
    {COL_Y3, 2}, {COL_Y3, 3}, {COL_Y3, 4}, {COL_Y3, 5}, {COL_Y3, 6},
    {COL_X4, 5}, {COL_X4, 6},
    {COL_Y4, 6},
};
constexpr uint32_t NUM_COPIES = sizeof(COPY_SCHEDULE) / sizeof(COPY_SCHEDULE[0]); // 33

//! Fresh register bank written (and crumb-decomposed in COL_FCR) at each
//! chain role.
constexpr uint32_t FRESH_BANK[NUM_CHAIN_ROLES] = {COL_L, COL_X3, COL_Y3, COL_I,
                                                  COL_L, COL_X4, COL_Y4};

// ============================================================================
// secp256k1 constants (SEC 2) and derived limb tables
// ============================================================================

//! p256 = 2^256 - 2^32 - 977, little-endian 64-bit words.
constexpr uint64_t P256_W[4] = {0xFFFFFFFEFFFFFC2FULL, 0xFFFFFFFFFFFFFFFFULL,
                                0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL};

//! Generator coordinates (SEC 2 section 2.4.1), big-endian bytes. The vector
//! tests additionally assert these equal libsecp256k1's G.
constexpr unsigned char GX_BE[32] = {
    0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC, 0x55, 0xA0, 0x62, 0x95,
    0xCE, 0x87, 0x0B, 0x07, 0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9,
    0x59, 0xF2, 0x81, 0x5B, 0x16, 0xF8, 0x17, 0x98};
constexpr unsigned char GY_BE[32] = {
    0x48, 0x3A, 0xDA, 0x77, 0x26, 0xA3, 0xC4, 0x65, 0x5D, 0xA4, 0xFB, 0xFC,
    0x0E, 0x11, 0x08, 0xA8, 0xFD, 0x17, 0xB4, 0x48, 0xA6, 0x85, 0x54, 0x19,
    0x9C, 0x47, 0xD0, 0x8F, 0xFB, 0x10, 0xD4, 0xB8};

void U256ToLimbs16(const U256& v, uint16_t out[SECP_NUM_LIMBS])
{
    for (uint32_t t = 0; t < SECP_NUM_LIMBS; ++t) {
        out[t] = static_cast<uint16_t>((v.w[t / 4] >> (16 * (t % 4))) & 0xFFFF);
    }
}

//! All limb/constant tables the AIR evaluation needs, built once.
struct SecpConsts {
    uint16_t p_limbs[SECP_NUM_LIMBS];
    Fp p_fp[SECP_NUM_LIMBS];
    uint16_t gx_limbs[SECP_NUM_LIMBS];
    Fp gx_fp[SECP_NUM_LIMBS];
    uint16_t gy_limbs[SECP_NUM_LIMBS];
    Fp gy_fp[SECP_NUM_LIMBS];
    //! (2^258 * p256) in 16-bit limb positions 0..32 (positions 0..15 zero;
    //! positions 16..32 are the limbs of 4*p256).
    uint16_t ofsp_limbs[SECP_CHAIN_POSITIONS];
    Fp ofsp_fp[SECP_CHAIN_POSITIONS];
    Fp pow4[8];          //!< 4^t
    Fp two16;            //!< 2^16
    Fp carry_k0_const;   //!< +2^16 * CARRY_OFFSET
    Fp carry_mid_const;  //!< +CARRY_OFFSET * (2^16 - 1)
    Fp carry_last_const; //!< -CARRY_OFFSET

    SecpConsts()
    {
        U256 p;
        p.w = {P256_W[0], P256_W[1], P256_W[2], P256_W[3]};
        U256ToLimbs16(p, p_limbs);
        const U256 gx = U256FromBytesBE(std::span<const unsigned char>(GX_BE, 32));
        const U256 gy = U256FromBytesBE(std::span<const unsigned char>(GY_BE, 32));
        U256ToLimbs16(gx, gx_limbs);
        U256ToLimbs16(gy, gy_limbs);
        for (uint32_t t = 0; t < SECP_NUM_LIMBS; ++t) {
            p_fp[t] = Fp(p_limbs[t]);
            gx_fp[t] = Fp(gx_limbs[t]);
            gy_fp[t] = Fp(gy_limbs[t]);
        }
        // 4*p256 as 5 x 64-bit words (shift left by 2).
        uint64_t fourp[5] = {0, 0, 0, 0, 0};
        uint64_t carry = 0;
        for (int i = 0; i < 4; ++i) {
            fourp[i] = (P256_W[i] << 2) | carry;
            carry = P256_W[i] >> 62;
        }
        fourp[4] = carry;
        for (uint32_t k = 0; k < SECP_CHAIN_POSITIONS; ++k) ofsp_limbs[k] = 0;
        for (uint32_t t = 0; t < 17; ++t) {
            const uint64_t word = fourp[t / 4];
            ofsp_limbs[16 + t] = static_cast<uint16_t>((word >> (16 * (t % 4))) & 0xFFFF);
        }
        assert(ofsp_limbs[32] == 3); // top limb of 4*p256
        for (uint32_t k = 0; k < SECP_CHAIN_POSITIONS; ++k) ofsp_fp[k] = Fp(ofsp_limbs[k]);
        Fp f = Fp::One();
        for (int t = 0; t < 8; ++t) {
            pow4[t] = f;
            f = f * Fp(4);
        }
        two16 = Fp(1ULL << 16);
        carry_k0_const = Fp((1ULL << 16) * SECP_CARRY_OFFSET);
        carry_mid_const = Fp(SECP_CARRY_OFFSET * ((1ULL << 16) - 1));
        carry_last_const = Fp::Zero() - Fp(SECP_CARRY_OFFSET);
    }
};

const SecpConsts& Consts()
{
    static const SecpConsts c;
    return c;
}

// ============================================================================
// The chain operand sums — ONE template shared by the Fp constraint evaluator
// and the int64 witness generator, so the two cannot diverge.
//
// For chain role j, computes t[0..32] = the position sums of
//     A*B  -  D  +  OFS*p256   (WITHOUT the -q'*p and carry terms)
// over the row's register banks. T is Fp or int64_t; RowT provides
// T Bank(base_col, limb).
// ============================================================================

template <typename T, typename RowT>
void ChainOperandSums(uint32_t role, const RowT& row, T t[SECP_CHAIN_POSITIONS])
{
    const SecpConsts& C = Consts();
    for (uint32_t k = 0; k < SECP_CHAIN_POSITIONS; ++k) t[k] = T(C.ofsp_limbs[k]);

    T a[SECP_NUM_LIMBS];
    T b[SECP_NUM_LIMBS];
    switch (role) {
    case 0: {
        // L*(2Y) - 3*X*X
        for (uint32_t i = 0; i < SECP_NUM_LIMBS; ++i) {
            a[i] = row.Bank(COL_L, i) + row.Bank(COL_L, i); // 2L
            b[i] = row.Bank(COL_X, i) + row.Bank(COL_X, i) + row.Bank(COL_X, i); // 3X
        }
        for (uint32_t i = 0; i < SECP_NUM_LIMBS; ++i) {
            for (uint32_t j = 0; j < SECP_NUM_LIMBS; ++j) {
                t[i + j] = t[i + j] + a[i] * row.Bank(COL_Y, j) - b[i] * row.Bank(COL_X, j);
            }
        }
        break;
    }
    case 1: {
        // L*L - (2X + X3)
        for (uint32_t i = 0; i < SECP_NUM_LIMBS; ++i) a[i] = row.Bank(COL_L, i);
        for (uint32_t i = 0; i < SECP_NUM_LIMBS; ++i) {
            for (uint32_t j = 0; j < SECP_NUM_LIMBS; ++j) {
                t[i + j] = t[i + j] + a[i] * a[j];
            }
            t[i] = t[i] - row.Bank(COL_X, i) - row.Bank(COL_X, i) - row.Bank(COL_X3, i);
        }
        break;
    }
    case 2: {
        // L*(X - X3) - (Y + Y3)
        for (uint32_t j = 0; j < SECP_NUM_LIMBS; ++j) {
            b[j] = row.Bank(COL_X, j) - row.Bank(COL_X3, j);
        }
        for (uint32_t i = 0; i < SECP_NUM_LIMBS; ++i) {
            for (uint32_t j = 0; j < SECP_NUM_LIMBS; ++j) {
                t[i + j] = t[i + j] + row.Bank(COL_L, i) * b[j];
            }
            t[i] = t[i] - row.Bank(COL_Y, i) - row.Bank(COL_Y3, i);
        }
        break;
    }
    case 3: {
        // (Gx - X3)*I - 1
        for (uint32_t i = 0; i < SECP_NUM_LIMBS; ++i) {
            a[i] = T(C.gx_limbs[i]) - row.Bank(COL_X3, i);
        }
        for (uint32_t i = 0; i < SECP_NUM_LIMBS; ++i) {
            for (uint32_t j = 0; j < SECP_NUM_LIMBS; ++j) {
                t[i + j] = t[i + j] + a[i] * row.Bank(COL_I, j);
            }
        }
        t[0] = t[0] - T(1);
        break;
    }
    case 4: {
        // (Gy - Y3)*I - L
        for (uint32_t i = 0; i < SECP_NUM_LIMBS; ++i) {
            a[i] = T(C.gy_limbs[i]) - row.Bank(COL_Y3, i);
        }
        for (uint32_t i = 0; i < SECP_NUM_LIMBS; ++i) {
            for (uint32_t j = 0; j < SECP_NUM_LIMBS; ++j) {
                t[i + j] = t[i + j] + a[i] * row.Bank(COL_I, j);
            }
            t[i] = t[i] - row.Bank(COL_L, i);
        }
        break;
    }
    case 5: {
        // L*L - (X3 + Gx + X4)
        for (uint32_t i = 0; i < SECP_NUM_LIMBS; ++i) a[i] = row.Bank(COL_L, i);
        for (uint32_t i = 0; i < SECP_NUM_LIMBS; ++i) {
            for (uint32_t j = 0; j < SECP_NUM_LIMBS; ++j) {
                t[i + j] = t[i + j] + a[i] * a[j];
            }
            t[i] = t[i] - row.Bank(COL_X3, i) - T(C.gx_limbs[i]) - row.Bank(COL_X4, i);
        }
        break;
    }
    case 6: {
        // L*(X3 - X4) - (Y3 + Y4)
        for (uint32_t j = 0; j < SECP_NUM_LIMBS; ++j) {
            b[j] = row.Bank(COL_X3, j) - row.Bank(COL_X4, j);
        }
        for (uint32_t i = 0; i < SECP_NUM_LIMBS; ++i) {
            for (uint32_t j = 0; j < SECP_NUM_LIMBS; ++j) {
                t[i + j] = t[i + j] + row.Bank(COL_L, i) * b[j];
            }
            t[i] = t[i] - row.Bank(COL_Y3, i) - row.Bank(COL_Y4, i);
        }
        break;
    }
    default:
        assert(false);
    }
}

// ============================================================================
// Fiat-Shamir composition coefficients (squeeze order is FIXED and identical
// in prover and verifier)
// ============================================================================

struct SecpCoeffs {
    std::array<Fp, NUM_CRUMB_COLS> crumb;                       //!< every row
    std::array<Fp, SECP_Q_LIMBS> qrec;                          //!< every row
    std::array<Fp, SECP_NUM_CARRIES> crec;                      //!< every row
    std::array<std::array<Fp, SECP_CHAIN_POSITIONS>, NUM_CHAIN_ROLES> chain;
    std::array<std::array<Fp, SECP_NUM_LIMBS>, NUM_CHAIN_ROLES> frec;
    std::array<Fp, NUM_COPIES * SECP_NUM_LIMBS> copy;
    Fp bit;
    std::array<Fp, 2 * SECP_NUM_LIMBS> sel;
    std::array<Fp, 2 * SECP_NUM_LIMBS> b_start;
    std::array<Fp, 2 * SECP_NUM_LIMBS> b_end;
};

void SqueezeSecpCoeffs(FiatShamirChannel& channel, SecpCoeffs& c)
{
    for (auto& v : c.crumb) v = channel.SqueezeField();
    for (auto& v : c.qrec) v = channel.SqueezeField();
    for (auto& v : c.crec) v = channel.SqueezeField();
    for (auto& role : c.chain) {
        for (auto& v : role) v = channel.SqueezeField();
    }
    for (auto& role : c.frec) {
        for (auto& v : role) v = channel.SqueezeField();
    }
    for (auto& v : c.copy) v = channel.SqueezeField();
    c.bit = channel.SqueezeField();
    for (auto& v : c.sel) v = channel.SqueezeField();
    for (auto& v : c.b_start) v = channel.SqueezeField();
    for (auto& v : c.b_end) v = channel.SqueezeField();
}

//! One boundary constraint (STK2 pattern).
struct BoundaryPoint {
    uint32_t row;
    uint32_t col;
    Fp expected;
    Fp coeff;
};

//! The 64-entry boundary set: (X, Y) = G at row 0, (X, Y) = P' at row N-1,
//! in the fixed order matching the coefficient squeeze order.
std::vector<BoundaryPoint> SecpBoundaryPoints(const uint16_t px[SECP_NUM_LIMBS],
                                              const uint16_t py[SECP_NUM_LIMBS],
                                              const SecpCoeffs& c, uint32_t trace_len)
{
    const SecpConsts& K = Consts();
    std::vector<BoundaryPoint> out;
    out.reserve(4 * SECP_NUM_LIMBS);
    for (uint32_t i = 0; i < SECP_NUM_LIMBS; ++i) {
        out.push_back({0, COL_X + i, K.gx_fp[i], c.b_start[i]});
    }
    for (uint32_t i = 0; i < SECP_NUM_LIMBS; ++i) {
        out.push_back({0, COL_Y + i, K.gy_fp[i], c.b_start[SECP_NUM_LIMBS + i]});
    }
    for (uint32_t i = 0; i < SECP_NUM_LIMBS; ++i) {
        out.push_back({trace_len - 1, COL_X + i, Fp(px[i]), c.b_end[i]});
    }
    for (uint32_t i = 0; i < SECP_NUM_LIMBS; ++i) {
        out.push_back({trace_len - 1, COL_Y + i, Fp(py[i]), c.b_end[SECP_NUM_LIMBS + i]});
    }
    return out;
}

//! Absorb the fixed public preamble: tag, binding, trace length, P' bytes.
void AbsorbPublicPreamble(FiatShamirChannel& channel,
                          std::span<const unsigned char> binding32,
                          uint32_t trace_length,
                          const std::array<unsigned char, 64>& point)
{
    channel.Absorb(reinterpret_cast<const unsigned char*>(TRANSCRIPT_TAG),
                   sizeof(TRANSCRIPT_TAG) - 1);
    channel.Absorb(binding32.data(), binding32.size());
    unsigned char len_buf[4] = {
        static_cast<unsigned char>(trace_length & 0xFF),
        static_cast<unsigned char>((trace_length >> 8) & 0xFF),
        static_cast<unsigned char>((trace_length >> 16) & 0xFF),
        static_cast<unsigned char>((trace_length >> 24) & 0xFF)};
    channel.Absorb(len_buf, 4);
    channel.Absorb(point.data(), point.size());
}

// ============================================================================
// The constraint-group evaluator, shared verbatim by the prover (on LDE rows)
// and the verifier (on the OOD frames). Groups by activation domain:
//   G_EVERY   : / Z_H                    (crumbs, q'/carry recomposition)
//   G_ROLE0+j : / Z_j, j = 0..6          (chains, fresh recomposition, copies)
//   G_ROLE7   : / Z_7                    (bit booleanity)
//   G_SELECT  : * (x - w^{N-1}) / Z_7    (select transitions)
// ============================================================================

constexpr uint32_t G_EVERY = 0;
constexpr uint32_t G_ROLE0 = 1; // + role for roles 0..6
constexpr uint32_t G_ROLE7 = 8;
constexpr uint32_t G_SELECT = 9;
constexpr uint32_t NUM_GROUPS = 10;

//! Row view over gathered cur/next cell arrays. `nxt` needs only the register
//! banks (columns < 128); callers may pass a 128-length array for it.
struct GatheredRow {
    const Fp* cur;
    const Fp* nxt;
    Fp Cur(uint32_t c) const { return cur[c]; }
    Fp Nxt(uint32_t c) const { return nxt[c]; }
    Fp Bank(uint32_t base, uint32_t limb) const { return cur[base + limb]; }
};

void EvalConstraintGroups(const SecpCoeffs& co, const GatheredRow& v, Fp out[NUM_GROUPS])
{
    const SecpConsts& C = Consts();
    for (uint32_t g = 0; g < NUM_GROUPS; ++g) out[g] = Fp::Zero();

    // ----- Every-row: crumb range checks v(v-1)(v-2)(v-3). -----
    {
        Fp acc = Fp::Zero();
        const Fp one = Fp::One();
        const Fp two = Fp(2);
        const Fp three = Fp(3);
        for (uint32_t c = 0; c < NUM_CRUMB_COLS; ++c) {
            const Fp x = v.Cur(COL_FCR + c);
            acc = acc + co.crumb[c] * (x * (x - one) * (x - two) * (x - three));
        }
        out[G_EVERY] = out[G_EVERY] + acc;
    }
    // ----- Every-row: q' limb recomposition (limbs 0..15: 8 crumbs; limb 16:
    // 2 crumbs). -----
    {
        Fp acc = Fp::Zero();
        for (uint32_t l = 0; l < 16; ++l) {
            Fp r = Fp::Zero();
            for (uint32_t t = 0; t < 8; ++t) {
                r = r + C.pow4[t] * v.Cur(COL_QCR + 8 * l + t);
            }
            acc = acc + co.qrec[l] * (v.Cur(COL_Q + l) - r);
        }
        {
            const Fp r = v.Cur(COL_QCR + 128) + Fp(4) * v.Cur(COL_QCR + 129);
            acc = acc + co.qrec[16] * (v.Cur(COL_Q + 16) - r);
        }
        out[G_EVERY] = out[G_EVERY] + acc;
    }
    // ----- Every-row: carry recomposition (12 crumbs each). -----
    {
        Fp acc = Fp::Zero();
        for (uint32_t l = 0; l < SECP_NUM_CARRIES; ++l) {
            Fp r = Fp::Zero();
            Fp w = Fp::One();
            for (uint32_t t = 0; t < SECP_CARRY_CRUMBS; ++t) {
                r = r + w * v.Cur(COL_CCR + SECP_CARRY_CRUMBS * l + t);
                w = w * Fp(4);
            }
            acc = acc + co.crec[l] * (v.Cur(COL_C + l) - r);
        }
        out[G_EVERY] = out[G_EVERY] + acc;
    }

    // ----- Role 0..6: carry chains + fresh recomposition + copies. -----
    for (uint32_t role = 0; role < NUM_CHAIN_ROLES; ++role) {
        Fp t[SECP_CHAIN_POSITIONS];
        ChainOperandSums<Fp>(role, v, t);
        // Subtract q'*p256.
        for (uint32_t i = 0; i < SECP_Q_LIMBS; ++i) {
            const Fp qi = v.Cur(COL_Q + i);
            for (uint32_t j = 0; j < SECP_NUM_LIMBS; ++j) {
                t[i + j] = t[i + j] - qi * C.p_fp[j];
            }
        }
        // Position constraints with offset carries.
        Fp acc = Fp::Zero();
        {
            const Fp pos0 = t[0] - C.two16 * v.Cur(COL_C + 0) + C.carry_k0_const;
            acc = acc + co.chain[role][0] * pos0;
            for (uint32_t k = 1; k <= 31; ++k) {
                const Fp pos = t[k] + v.Cur(COL_C + k - 1) - C.two16 * v.Cur(COL_C + k) +
                               C.carry_mid_const;
                acc = acc + co.chain[role][k] * pos;
            }
            const Fp pos32 = t[32] + v.Cur(COL_C + 31) + C.carry_last_const;
            acc = acc + co.chain[role][32] * pos32;
        }
        // Fresh-value recomposition against COL_FCR.
        {
            const uint32_t bank = FRESH_BANK[role];
            for (uint32_t l = 0; l < SECP_NUM_LIMBS; ++l) {
                Fp r = Fp::Zero();
                for (uint32_t tt = 0; tt < 8; ++tt) {
                    r = r + C.pow4[tt] * v.Cur(COL_FCR + 8 * l + tt);
                }
                acc = acc + co.frec[role][l] * (v.Cur(bank + l) - r);
            }
        }
        out[G_ROLE0 + role] = out[G_ROLE0 + role] + acc;
    }
    // Copies (grouped into their role's activation domain).
    for (uint32_t ci = 0; ci < NUM_COPIES; ++ci) {
        const uint32_t bank = COPY_SCHEDULE[ci].bank;
        const uint32_t role = COPY_SCHEDULE[ci].role;
        Fp acc = Fp::Zero();
        for (uint32_t l = 0; l < SECP_NUM_LIMBS; ++l) {
            acc = acc + co.copy[ci * SECP_NUM_LIMBS + l] * (v.Nxt(bank + l) - v.Cur(bank + l));
        }
        out[G_ROLE0 + role] = out[G_ROLE0 + role] + acc;
    }

    // ----- Role 7: bit booleanity; select transitions (excluded at N-1 by
    // the caller's (x - w^{N-1}) multiplier). -----
    {
        const Fp b = v.Cur(COL_B);
        out[G_ROLE7] = co.bit * (b * b - b);

        Fp acc = Fp::Zero();
        const Fp one_minus_b = Fp::One() - b;
        for (uint32_t l = 0; l < SECP_NUM_LIMBS; ++l) {
            const Fp selx = b * v.Cur(COL_X4 + l) + one_minus_b * v.Cur(COL_X3 + l);
            acc = acc + co.sel[l] * (v.Nxt(COL_X + l) - selx);
            const Fp sely = b * v.Cur(COL_Y4 + l) + one_minus_b * v.Cur(COL_Y3 + l);
            acc = acc + co.sel[SECP_NUM_LIMBS + l] * (v.Nxt(COL_Y + l) - sely);
        }
        out[G_SELECT] = acc;
    }
}

// ============================================================================
// Local copies of the STK2 verifier helpers (see file header)
// ============================================================================

bool VerifyMerklePathLocal(const std::array<Fp, stark::POSEIDON_CAPACITY>& root,
                           uint64_t index,
                           const std::array<Fp, stark::POSEIDON_CAPACITY>& leaf_hash,
                           const MerklePath& path)
{
    std::array<Fp, stark::POSEIDON_CAPACITY> current = leaf_hash;
    for (size_t i = 0; i < path.siblings.size(); ++i) {
        if (index & 1) {
            current = PoseidonMerkleHash(path.siblings[i], current);
        } else {
            current = PoseidonMerkleHash(current, path.siblings[i]);
        }
        index >>= 1;
    }
    for (int i = 0; i < stark::POSEIDON_CAPACITY; ++i) {
        if (current[i] != root[i]) return false;
    }
    return true;
}

constexpr Fp TWO_INV = Fp::FromRaw(Fp::TWO_INV_RAW);

bool FriFoldLocal(Fp f_x, Fp f_neg_x, Fp x, Fp alpha, Fp& result)
{
    if (x.IsZero()) return false;
    const Fp x_inv = x.Inv();
    const Fp even = (f_x + f_neg_x) * TWO_INV;
    const Fp odd = (f_x - f_neg_x) * TWO_INV * x_inv;
    result = even + alpha * odd;
    return true;
}

bool ComputeDeepValueLocal(const std::vector<Fp>& trace_at_x,
                           Fp constraint_at_x,
                           const std::vector<std::vector<Fp>>& ood_trace,
                           const std::vector<Fp>& ood_constraint,
                           Fp x, Fp z, Fp z_g,
                           const std::vector<Fp>& alphas,
                           const std::vector<Fp>& betas,
                           const std::vector<Fp>& gammas,
                           Fp& result)
{
    const Fp x_minus_z = x - z;
    const Fp x_minus_zg = x - z_g;
    if (x_minus_z.IsZero() || x_minus_zg.IsZero()) return false;
    const Fp x_minus_z_inv = x_minus_z.Inv();
    const Fp x_minus_zg_inv = x_minus_zg.Inv();

    result = Fp::Zero();
    if (!ood_trace.empty()) {
        for (size_t i = 0; i < trace_at_x.size() && i < ood_trace[0].size() && i < alphas.size(); ++i) {
            result = result + alphas[i] * (trace_at_x[i] - ood_trace[0][i]) * x_minus_z_inv;
        }
    }
    if (ood_trace.size() > 1) {
        for (size_t i = 0; i < trace_at_x.size() && i < ood_trace[1].size() && i < betas.size(); ++i) {
            result = result + betas[i] * (trace_at_x[i] - ood_trace[1][i]) * x_minus_zg_inv;
        }
    }
    if (!ood_constraint.empty() && !gammas.empty()) {
        result = result + gammas[0] * (constraint_at_x - ood_constraint[0]) * x_minus_z_inv;
    }
    return true;
}

bool VerifyFRILocal(const SecpStarkProof& proof,
                    const std::vector<Fp>& fri_alphas,
                    const std::vector<uint64_t>& query_indices,
                    const std::vector<Fp>& initial_values,
                    uint64_t domain_size,
                    Fp coset_shift)
{
    const uint32_t num_queries = proof.num_queries;
    const uint32_t num_layers = proof.fri_layers;

    std::vector<uint64_t> current_indices = query_indices;
    std::vector<Fp> current_values = initial_values;
    uint64_t current_domain_size = domain_size;

    Fp g_lde = Fp::RootOfUnity(domain_size);
    Fp current_shift = coset_shift;

    for (uint32_t layer = 0; layer < num_layers; ++layer) {
        const Fp alpha = fri_alphas[layer];
        const uint64_t half = current_domain_size / 2;

        for (uint32_t q = 0; q < num_queries; ++q) {
            if (q >= proof.queries.size()) return false;
            if (layer >= proof.queries[q].fri_layers.size()) return false;
            const FriQueryLayer& fri_query = proof.queries[q].fri_layers[layer];
            const uint64_t idx = current_indices[q];

            if (fri_query.value != current_values[q]) return false;

            const Fp f_at_idx = current_values[q];
            const Fp f_at_sib = fri_query.sibling_value;
            const uint64_t small_idx = idx % half;
            const Fp x = current_shift * g_lde.Pow(small_idx);

            Fp f_x, f_neg_x;
            if (idx < half) {
                f_x = f_at_idx;
                f_neg_x = f_at_sib;
            } else {
                f_x = f_at_sib;
                f_neg_x = f_at_idx;
            }

            Fp pair[2] = {f_x, f_neg_x};
            const auto leaf_hash = PoseidonHash(pair, 2);
            if (layer >= proof.fri_commitments.size()) return false;
            if (!VerifyMerklePathLocal(proof.fri_commitments[layer], small_idx, leaf_hash,
                                       fri_query.path)) {
                return false;
            }

            Fp folded;
            if (!FriFoldLocal(f_x, f_neg_x, x, alpha, folded)) return false;
            current_values[q] = folded;
            current_indices[q] = small_idx;
        }

        g_lde = g_lde * g_lde;
        current_shift = current_shift * current_shift;
        current_domain_size = half;
    }

    for (uint32_t q = 0; q < num_queries; ++q) {
        const Fp x = g_lde.Pow(current_indices[q]);
        const Fp expected = stark::EvaluatePolynomial(proof.fri_final_coeffs, x);
        if (current_values[q] != expected) return false;
    }
    return true;
}

// ============================================================================
// Prover-side performance helpers (local copies; NOT on the verify path)
// ============================================================================

void ParallelFor(uint64_t n, uint64_t serial_threshold,
                 const std::function<void(uint64_t, uint64_t)>& fn)
{
    const uint64_t hw = std::max(1u, std::thread::hardware_concurrency());
    const uint64_t workers = std::min<uint64_t>(16, std::min<uint64_t>(hw, n == 0 ? 1 : n));
    if (workers <= 1 || n < serial_threshold) {
        fn(0, n);
        return;
    }
    std::vector<std::thread> threads;
    threads.reserve(workers);
    const uint64_t chunk = (n + workers - 1) / workers;
    for (uint64_t w = 0; w < workers; ++w) {
        const uint64_t begin = w * chunk;
        const uint64_t end = std::min(n, begin + chunk);
        if (begin >= end) break;
        threads.emplace_back(fn, begin, end);
    }
    for (auto& t : threads) t.join();
}

void BatchInverse(std::span<Fp> vals)
{
    if (vals.empty()) return;
    std::vector<Fp> prefix(vals.size());
    Fp acc = Fp::One();
    for (size_t i = 0; i < vals.size(); ++i) {
        prefix[i] = acc;
        acc = acc * vals[i];
    }
    Fp inv = acc.Inv();
    for (size_t i = vals.size(); i-- > 0;) {
        const Fp orig = vals[i];
        vals[i] = inv * prefix[i];
        inv = inv * orig;
    }
}

MerkleTree BuildMerkleParallel(const std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>>& leaves)
{
    MerkleTree tree;
    tree.num_leaves = static_cast<uint32_t>(leaves.size());
    if (tree.num_leaves == 0 || (tree.num_leaves & (tree.num_leaves - 1)) != 0) {
        tree.num_leaves = 0;
        return tree;
    }
    tree.nodes.resize(2 * static_cast<size_t>(tree.num_leaves));
    ParallelFor(tree.num_leaves, 1u << 14, [&](uint64_t b, uint64_t e) {
        for (uint64_t i = b; i < e; ++i) tree.nodes[tree.num_leaves + i] = leaves[i];
    });
    for (uint32_t level_size = tree.num_leaves / 2; level_size >= 1; level_size /= 2) {
        ParallelFor(level_size, 1u << 14, [&](uint64_t b, uint64_t e) {
            for (uint64_t i = b; i < e; ++i) {
                const uint64_t k = level_size + i;
                tree.nodes[k] = PoseidonMerkleHash(tree.nodes[2 * k], tree.nodes[2 * k + 1]);
            }
        });
        if (level_size == 1) break;
    }
    return tree;
}

// ============================================================================
// Serialization helpers (local copies)
// ============================================================================

void WriteU8(std::vector<unsigned char>& out, uint8_t v) { out.push_back(v); }

void WriteU32LE(std::vector<unsigned char>& out, uint32_t v)
{
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<unsigned char>((v >> (8 * i)) & 0xFF));
}

void WriteU64LE(std::vector<unsigned char>& out, uint64_t v)
{
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<unsigned char>((v >> (8 * i)) & 0xFF));
}

void WriteFp(std::vector<unsigned char>& out, Fp v)
{
    unsigned char buf[8];
    v.Serialize(buf);
    out.insert(out.end(), buf, buf + 8);
}

void WriteDigest(std::vector<unsigned char>& out, const std::array<Fp, stark::POSEIDON_CAPACITY>& d)
{
    for (int i = 0; i < stark::POSEIDON_CAPACITY; ++i) WriteFp(out, d[i]);
}

void WriteMerklePathOut(std::vector<unsigned char>& out, const MerklePath& path)
{
    for (const auto& sibling : path.siblings) WriteDigest(out, sibling);
}

class SecpProofReader
{
    const unsigned char* m_data;
    size_t m_size;
    size_t m_pos{0};

public:
    explicit SecpProofReader(std::span<const unsigned char> data)
        : m_data(data.data()), m_size(data.size()) {}

    bool HasBytes(size_t n) const { return n <= m_size - m_pos; }
    size_t Remaining() const { return m_size - m_pos; }

    bool ReadBytes(unsigned char* out, size_t n)
    {
        if (!HasBytes(n)) return false;
        std::memcpy(out, m_data + m_pos, n);
        m_pos += n;
        return true;
    }
    bool ReadU8(uint8_t& out)
    {
        if (!HasBytes(1)) return false;
        out = m_data[m_pos++];
        return true;
    }
    bool ReadU32LE(uint32_t& out)
    {
        if (!HasBytes(4)) return false;
        out = 0;
        for (int i = 3; i >= 0; --i) out = (out << 8) | m_data[m_pos + static_cast<size_t>(i)];
        m_pos += 4;
        return true;
    }
    bool ReadU64LE(uint64_t& out)
    {
        if (!HasBytes(8)) return false;
        out = 0;
        for (int i = 7; i >= 0; --i) out = (out << 8) | m_data[m_pos + static_cast<size_t>(i)];
        m_pos += 8;
        return true;
    }
    bool ReadFp(Fp& out)
    {
        if (!HasBytes(8)) return false;
        unsigned char buf[8];
        std::memcpy(buf, m_data + m_pos, 8);
        m_pos += 8;
        return Fp::Deserialize(buf, out);
    }
    bool ReadDigest(std::array<Fp, stark::POSEIDON_CAPACITY>& out)
    {
        for (int i = 0; i < stark::POSEIDON_CAPACITY; ++i) {
            if (!ReadFp(out[i])) return false;
        }
        return true;
    }
    bool ReadMerklePathIn(MerklePath& path, uint32_t depth)
    {
        path.siblings.resize(depth);
        for (uint32_t i = 0; i < depth; ++i) {
            if (!ReadDigest(path.siblings[i])) return false;
        }
        return true;
    }
};

bool ValidateSecpParams(const SecpStarkProof& p)
{
    if (!IsPow2(p.trace_length)) return false;
    if (p.trace_length < SECP_MIN_TRACE_LENGTH || p.trace_length > SECP_MAX_TRACE_LENGTH) {
        return false;
    }
    if (p.num_columns != SECP_NUM_COLUMNS) return false;
    if (p.blowup_factor != SECP_BLOWUP_FACTOR) return false;
    if (p.num_queries != SECP_NUM_QUERIES) return false;
    if (p.fri_layers == 0 || p.fri_layers != CanonicalFriLayers(p.trace_length)) return false;
    // The claimed point coordinates must be canonical field residues (the
    // boundary limbs are only meaningful for canonical P').
    const U256 p256{{P256_W[0], P256_W[1], P256_W[2], P256_W[3]}};
    const U256 px = U256FromBytesBE(std::span<const unsigned char>(p.point.data(), 32));
    const U256 py = U256FromBytesBE(std::span<const unsigned char>(p.point.data() + 32, 32));
    auto less_than = [](const U256& a, const U256& b) {
        for (int i = 3; i >= 0; --i) {
            if (a.w[i] != b.w[i]) return a.w[i] < b.w[i];
        }
        return false;
    };
    if (!less_than(px, p256) || !less_than(py, p256)) return false;
    return true;
}

// ============================================================================
// Out-of-circuit 256-bit arithmetic (witness generation + tests only)
// ============================================================================

int Cmp256(const U256& a, const U256& b)
{
    for (int i = 3; i >= 0; --i) {
        if (a.w[i] != b.w[i]) return a.w[i] < b.w[i] ? -1 : 1;
    }
    return 0;
}

//! a - b, assuming a >= b.
U256 Sub256(const U256& a, const U256& b)
{
    U256 r;
    unsigned char borrow = 0;
    for (int i = 0; i < 4; ++i) {
        const uint64_t bi = b.w[i] + borrow;
        const unsigned char b2 = (bi < b.w[i]) ? 1 : 0; // b + borrow overflowed
        r.w[i] = a.w[i] - bi;
        borrow = b2 | ((a.w[i] < bi) ? 1 : 0);
    }
    return r;
}

const U256& P256()
{
    static const U256 p{{P256_W[0], P256_W[1], P256_W[2], P256_W[3]}};
    return p;
}

//! Reduce an 8-word (512-bit) value mod p256 using 2^256 == c (mod p).
U256 ReduceWideModP(const uint64_t in[8])
{
    // T = low + hi * c   (hi*c is 4x33-bit -> 5 words)
    uint64_t t[6] = {0, 0, 0, 0, 0, 0};
    {
        __uint128_t carry = 0;
        for (int i = 0; i < 4; ++i) {
            const __uint128_t v = static_cast<__uint128_t>(in[4 + i]) * SECP_C_SMALL +
                                  in[i] + static_cast<uint64_t>(carry);
            t[i] = static_cast<uint64_t>(v);
            carry = v >> 64;
        }
        t[4] = static_cast<uint64_t>(carry);
    }
    // Fold t[4] (< 2^34) back in.
    uint64_t r[5] = {0, 0, 0, 0, 0};
    {
        __uint128_t v = static_cast<__uint128_t>(t[4]) * SECP_C_SMALL + t[0];
        r[0] = static_cast<uint64_t>(v);
        uint64_t carry = static_cast<uint64_t>(v >> 64);
        for (int i = 1; i < 4; ++i) {
            const uint64_t s = t[i] + carry;
            carry = (s < carry) ? 1 : 0;
            r[i] = s;
        }
        r[4] = carry;
    }
    // Final conditional subtractions (value < 2^257).
    U256 out{{r[0], r[1], r[2], r[3]}};
    while (r[4] != 0 || Cmp256(out, P256()) >= 0) {
        // Subtract p (borrowing from the 5th word when out < p).
        const U256 before = out;
        out = Sub256(out, P256());
        if (Cmp256(before, P256()) < 0) {
            // We borrowed from r[4].
            r[4] -= 1;
        }
    }
    return out;
}

} // namespace

U256 U256FromBytesBE(std::span<const unsigned char> be32)
{
    U256 r;
    assert(be32.size() == 32);
    for (int i = 0; i < 4; ++i) {
        uint64_t v = 0;
        for (int b = 0; b < 8; ++b) {
            v = (v << 8) | be32[static_cast<size_t>((3 - i) * 8 + b)];
        }
        r.w[i] = v;
    }
    return r;
}

void U256ToBytesBE(const U256& v, unsigned char out[32])
{
    for (int i = 0; i < 4; ++i) {
        for (int b = 0; b < 8; ++b) {
            out[(3 - i) * 8 + b] = static_cast<unsigned char>((v.w[i] >> (8 * (7 - b))) & 0xFF);
        }
    }
}

U256 AddModP(const U256& a, const U256& b)
{
    uint64_t r[5] = {0, 0, 0, 0, 0};
    unsigned char carry = 0;
    for (int i = 0; i < 4; ++i) {
        const uint64_t s1 = a.w[i] + carry;
        const unsigned char c1 = (s1 < a.w[i]) ? 1 : 0;
        const uint64_t s2 = s1 + b.w[i];
        carry = c1 | ((s2 < s1) ? 1 : 0);
        r[i] = s2;
    }
    r[4] = carry;
    U256 out{{r[0], r[1], r[2], r[3]}};
    while (r[4] != 0 || Cmp256(out, P256()) >= 0) {
        const U256 before = out;
        out = Sub256(out, P256());
        if (Cmp256(before, P256()) < 0) r[4] -= 1;
    }
    return out;
}

U256 SubModP(const U256& a, const U256& b)
{
    if (Cmp256(a, b) >= 0) return Sub256(a, b);
    // a - b + p
    const U256 diff = Sub256(b, a); // b - a <= p
    return Sub256(P256(), diff);
}

U256 MulModP(const U256& a, const U256& b)
{
    uint64_t prod[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 4; ++i) {
        __uint128_t carry = 0;
        for (int j = 0; j < 4; ++j) {
            const __uint128_t v = static_cast<__uint128_t>(a.w[i]) * b.w[j] + prod[i + j] +
                                  static_cast<uint64_t>(carry);
            prod[i + j] = static_cast<uint64_t>(v);
            carry = v >> 64;
        }
        prod[i + 4] = static_cast<uint64_t>(carry);
    }
    return ReduceWideModP(prod);
}

U256 InvModP(const U256& a)
{
    // Fermat: a^(p-2). Exponent p-2, little-endian words.
    const uint64_t e[4] = {0xFFFFFFFEFFFFFC2DULL, 0xFFFFFFFFFFFFFFFFULL,
                           0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL};
    U256 result{{1, 0, 0, 0}};
    U256 base = a;
    for (int word = 0; word < 4; ++word) {
        uint64_t bits = e[word];
        for (int i = 0; i < 64; ++i) {
            if (bits & 1) result = MulModP(result, base);
            base = MulModP(base, base);
            bits >>= 1;
        }
    }
    return result;
}

AffinePoint SecpGenerator()
{
    AffinePoint g;
    g.x = U256FromBytesBE(std::span<const unsigned char>(GX_BE, 32));
    g.y = U256FromBytesBE(std::span<const unsigned char>(GY_BE, 32));
    return g;
}

AffinePoint PointDouble(const AffinePoint& p)
{
    const U256 two_y = AddModP(p.y, p.y);
    const U256 x2 = MulModP(p.x, p.x);
    const U256 three_x2 = AddModP(AddModP(x2, x2), x2);
    const U256 lam = MulModP(three_x2, InvModP(two_y));
    AffinePoint r;
    r.x = SubModP(MulModP(lam, lam), AddModP(p.x, p.x));
    r.y = SubModP(MulModP(lam, SubModP(p.x, r.x)), p.y);
    return r;
}

bool PointAdd(const AffinePoint& p, const AffinePoint& q, AffinePoint& out)
{
    if (Cmp256(p.x, q.x) == 0) return false;
    const U256 lam = MulModP(SubModP(q.y, p.y), InvModP(SubModP(q.x, p.x)));
    AffinePoint r;
    r.x = SubModP(SubModP(MulModP(lam, lam), p.x), q.x);
    r.y = SubModP(MulModP(lam, SubModP(p.x, r.x)), p.y);
    out = r;
    return true;
}

// ============================================================================
// Exact length + deserialization
// ============================================================================

uint64_t SecpProofExactLength(uint32_t trace_length)
{
    if (!IsPow2(trace_length)) return 0;
    if (trace_length < SECP_MIN_TRACE_LENGTH || trace_length > SECP_MAX_TRACE_LENGTH) return 0;
    const uint32_t fri_layers = CanonicalFriLayers(trace_length);
    const uint64_t lde = static_cast<uint64_t>(trace_length) * SECP_BLOWUP_FACTOR;
    const uint32_t depth = Log2Exact(lde);
    uint32_t final_domain = 0;
    if (!stark::FinalFriDomainSize(static_cast<uint32_t>(lde), fri_layers, final_domain)) return 0;
    uint32_t final_len = 0;
    if (!stark::FinalFriPolynomialLength(final_domain, SECP_BLOWUP_FACTOR, final_len)) return 0;

    const uint64_t header = 4 + 1 + 4 * 5 + 8;
    const uint64_t publics = 64;
    const uint64_t commitments = 2 * 32;
    const uint64_t ood = (2 * static_cast<uint64_t>(SECP_NUM_COLUMNS) + 1) * 8;
    const uint64_t fri_commits = static_cast<uint64_t>(fri_layers) * 32;
    const uint64_t fri_final = static_cast<uint64_t>(final_len) * 8;
    uint64_t per_query = static_cast<uint64_t>(SECP_NUM_COLUMNS) * 8 +
                         static_cast<uint64_t>(depth) * 32;
    per_query += 8 + static_cast<uint64_t>(depth) * 32;
    for (uint32_t l = 0; l < fri_layers; ++l) {
        per_query += 2 * 8 + static_cast<uint64_t>(depth - 1 - l) * 32;
    }
    return header + publics + commitments + ood + fri_commits + fri_final +
           static_cast<uint64_t>(SECP_NUM_QUERIES) * per_query;
}

bool DeserializeSecpProof(std::span<const unsigned char> data, SecpStarkProof& proof)
{
    if (data.size() > SECP_MAX_PROOF_BYTES) return false;
    if (data.size() < 33 + 64) return false;

    SecpProofReader reader(data);

    unsigned char magic[4];
    if (!reader.ReadBytes(magic, 4)) return false;
    if (std::memcmp(magic, SECP_PROOF_MAGIC, 4) != 0) return false;
    uint8_t version = 0;
    if (!reader.ReadU8(version)) return false;
    if (version != SECP_PROOF_VERSION) return false;

    if (!reader.ReadU32LE(proof.trace_length)) return false;
    if (!reader.ReadU32LE(proof.num_columns)) return false;
    if (!reader.ReadU32LE(proof.blowup_factor)) return false;
    if (!reader.ReadU32LE(proof.num_queries)) return false;
    if (!reader.ReadU32LE(proof.fri_layers)) return false;
    if (!reader.ReadU64LE(proof.grinding_nonce)) return false;

    if (!reader.ReadBytes(proof.point.data(), proof.point.size())) return false;

    if (!ValidateSecpParams(proof)) return false;
    if (data.size() != SecpProofExactLength(proof.trace_length)) return false;

    if (!reader.ReadDigest(proof.trace_commitment)) return false;
    if (!reader.ReadDigest(proof.constraint_commitment)) return false;

    proof.ood_trace_evals.assign(2, std::vector<Fp>(proof.num_columns));
    for (int frame = 0; frame < 2; ++frame) {
        for (uint32_t col = 0; col < proof.num_columns; ++col) {
            if (!reader.ReadFp(proof.ood_trace_evals[frame][col])) return false;
        }
    }
    proof.ood_constraint_evals.assign(1, Fp::Zero());
    if (!reader.ReadFp(proof.ood_constraint_evals[0])) return false;

    proof.fri_commitments.resize(proof.fri_layers);
    for (uint32_t i = 0; i < proof.fri_layers; ++i) {
        if (!reader.ReadDigest(proof.fri_commitments[i])) return false;
    }

    const uint64_t lde = static_cast<uint64_t>(proof.trace_length) * proof.blowup_factor;
    uint32_t final_domain = 0;
    if (!stark::FinalFriDomainSize(static_cast<uint32_t>(lde), proof.fri_layers, final_domain)) {
        return false;
    }
    uint32_t final_len = 0;
    if (!stark::FinalFriPolynomialLength(final_domain, proof.blowup_factor, final_len)) return false;
    proof.fri_final_coeffs.resize(final_len);
    for (uint32_t i = 0; i < final_len; ++i) {
        if (!reader.ReadFp(proof.fri_final_coeffs[i])) return false;
    }

    const uint32_t depth = Log2Exact(lde);
    proof.queries.resize(proof.num_queries);
    for (uint32_t q = 0; q < proof.num_queries; ++q) {
        QueryProof& qp = proof.queries[q];
        qp.trace_values.resize(proof.num_columns);
        for (uint32_t col = 0; col < proof.num_columns; ++col) {
            if (!reader.ReadFp(qp.trace_values[col])) return false;
        }
        if (!reader.ReadMerklePathIn(qp.trace_path, depth)) return false;
        if (!reader.ReadFp(qp.constraint_value)) return false;
        if (!reader.ReadMerklePathIn(qp.constraint_path, depth)) return false;

        qp.fri_layers.resize(proof.fri_layers);
        uint32_t fri_depth = depth;
        for (uint32_t layer = 0; layer < proof.fri_layers; ++layer) {
            FriQueryLayer& fl = qp.fri_layers[layer];
            if (!reader.ReadFp(fl.value)) return false;
            if (!reader.ReadFp(fl.sibling_value)) return false;
            fri_depth = (fri_depth > 1) ? fri_depth - 1 : 0;
            if (!reader.ReadMerklePathIn(fl.path, fri_depth)) return false;
        }
    }

    if (reader.Remaining() != 0) return false;
    return true;
}

// ============================================================================
// Trace building (prover-side witness generation)
// ============================================================================

namespace {

//! int64 row view over the register limbs of one chain row.
struct IntRow {
    const uint16_t* banks[8]; //!< X, Y, L, I, X3, Y3, X4, Y4 (16 limbs each)
    int64_t Bank(uint32_t base, uint32_t limb) const
    {
        return static_cast<int64_t>(banks[base / SECP_NUM_LIMBS][limb]);
    }
};

//! Column-major trace.
using TraceCols = std::vector<std::vector<Fp>>;

void SetLimbs(TraceCols& tr, uint32_t col0, uint32_t row, const uint16_t limbs[SECP_NUM_LIMBS])
{
    for (uint32_t t = 0; t < SECP_NUM_LIMBS; ++t) tr[col0 + t][row] = Fp(limbs[t]);
}

void SetCrumbs(TraceCols& tr, uint32_t col0, uint32_t row, uint64_t value, uint32_t ncrumbs)
{
    for (uint32_t t = 0; t < ncrumbs; ++t) {
        tr[col0 + t][row] = Fp(value & 3);
        value >>= 2;
    }
    assert(value == 0);
}

//! Compute and fill one chain row's q', carries and crumbs. `row_ints` holds
//! the register limbs already placed in the row; `fresh` is the fresh bank's
//! limbs (crumb-decomposed into COL_FCR). Returns false on any internal
//! inconsistency (fail-closed).
bool FillChainWitness(TraceCols& tr, uint32_t row, uint32_t role, const IntRow& row_ints,
                      const uint16_t fresh[SECP_NUM_LIMBS])
{
    const SecpConsts& C = Consts();
    // Operand position sums (same template as the constraint evaluator).
    int64_t s[SECP_CHAIN_POSITIONS];
    ChainOperandSums<int64_t>(role, row_ints, s);

    // W = sum s_k 2^{16k} as unsigned 16-bit limbs (W >= 0 by the OFS choice).
    uint16_t wl[36] = {0};
    {
        int64_t carry = 0;
        for (uint32_t k = 0; k < SECP_CHAIN_POSITIONS; ++k) {
            const int64_t tot = s[k] + carry;
            const int64_t limb = tot & 0xFFFF;
            wl[k] = static_cast<uint16_t>(limb);
            carry = (tot - limb) >> 16;
        }
        for (uint32_t k = SECP_CHAIN_POSITIONS; k < 36; ++k) {
            const int64_t limb = carry & 0xFFFF;
            wl[k] = static_cast<uint16_t>(limb);
            carry = (carry - limb) >> 16;
        }
        if (carry != 0) return false; // W >= 2^576 or negative: impossible
    }
    // q' = W / p256 (exact). 9-word arithmetic with the special-form fold.
    uint64_t W[9] = {0};
    for (uint32_t k = 0; k < 36; ++k) {
        W[k / 4] |= static_cast<uint64_t>(wl[k]) << (16 * (k % 4));
    }
    uint64_t q[5] = {0};
    for (int rounds = 0; rounds < 8; ++rounds) {
        uint64_t hi[5] = {W[4], W[5], W[6], W[7], W[8]};
        bool hi_zero = true;
        for (uint64_t h : hi) {
            if (h != 0) hi_zero = false;
        }
        if (hi_zero) break;
        // q += hi
        {
            unsigned char carry = 0;
            for (int i = 0; i < 5; ++i) {
                const uint64_t s1 = q[i] + carry;
                const unsigned char c1 = (s1 < q[i]) ? 1 : 0;
                const uint64_t s2 = s1 + hi[i];
                carry = c1 | ((s2 < s1) ? 1 : 0);
                q[i] = s2;
            }
            if (carry != 0) return false;
        }
        // W = (W mod 2^256) + hi * c
        uint64_t nw[9] = {W[0], W[1], W[2], W[3], 0, 0, 0, 0, 0};
        __uint128_t carry = 0;
        for (int i = 0; i < 5; ++i) {
            const __uint128_t v = static_cast<__uint128_t>(hi[i]) * SECP_C_SMALL + nw[i] +
                                  static_cast<uint64_t>(carry);
            nw[i] = static_cast<uint64_t>(v);
            carry = v >> 64;
        }
        nw[5] = static_cast<uint64_t>(carry);
        for (int i = 0; i < 9; ++i) W[i] = nw[i];
    }
    // Final: subtract p while W >= p.
    {
        U256 low{{W[0], W[1], W[2], W[3]}};
        uint64_t extra = W[4];
        for (int i = 5; i < 9; ++i) {
            if (W[i] != 0) return false;
        }
        while (extra != 0 || Cmp256(low, P256()) >= 0) {
            const U256 before = low;
            low = Sub256(low, P256());
            if (Cmp256(before, P256()) < 0) {
                if (extra == 0) return false;
                extra -= 1;
            }
            // q += 1
            unsigned char carry = 1;
            for (int i = 0; i < 5 && carry; ++i) {
                q[i] += 1;
                carry = (q[i] == 0) ? 1 : 0;
            }
        }
        // Exact division: remainder must be zero.
        for (int i = 0; i < 4; ++i) {
            if (low.w[i] != 0) return false;
        }
    }
    // q' limbs: 17 x 16-bit, top limb < 16 (2 crumbs).
    uint16_t ql[SECP_Q_LIMBS];
    {
        for (uint32_t t = 0; t < SECP_Q_LIMBS; ++t) {
            ql[t] = static_cast<uint16_t>((q[t / 4] >> (16 * (t % 4))) & 0xFFFF);
        }
        // Everything above limb 16 must be zero, and limb 16 < 16.
        if ((q[4] >> 16) != 0) return false;
        if (ql[16] >= 16) return false;
    }
    // Carries: s'_k = s_k - conv(q', p)_k, then the exact carry chain.
    int64_t carries[SECP_NUM_CARRIES];
    {
        int64_t sp[SECP_CHAIN_POSITIONS];
        for (uint32_t k = 0; k < SECP_CHAIN_POSITIONS; ++k) sp[k] = s[k];
        for (uint32_t i = 0; i < SECP_Q_LIMBS; ++i) {
            for (uint32_t j = 0; j < SECP_NUM_LIMBS; ++j) {
                sp[i + j] -= static_cast<int64_t>(ql[i]) * C.p_limbs[j];
            }
        }
        int64_t c_prev = 0;
        for (uint32_t k = 0; k < SECP_NUM_CARRIES; ++k) {
            const int64_t tot = sp[k] + c_prev;
            if ((tot & 0xFFFF) != 0) return false;
            const int64_t ck = tot >> 16;
            if (ck <= -static_cast<int64_t>(SECP_CARRY_OFFSET) ||
                ck >= static_cast<int64_t>(SECP_CARRY_OFFSET)) {
                return false;
            }
            carries[k] = ck;
            c_prev = ck;
        }
        if (sp[32] + c_prev != 0) return false;
    }
    // Fill the cells.
    for (uint32_t t = 0; t < SECP_Q_LIMBS; ++t) tr[COL_Q + t][row] = Fp(ql[t]);
    for (uint32_t k = 0; k < SECP_NUM_CARRIES; ++k) {
        tr[COL_C + k][row] = Fp(static_cast<uint64_t>(carries[k] + static_cast<int64_t>(SECP_CARRY_OFFSET)));
    }
    for (uint32_t l = 0; l < SECP_NUM_LIMBS; ++l) {
        SetCrumbs(tr, COL_FCR + 8 * l, row, fresh[l], 8);
        SetCrumbs(tr, COL_QCR + 8 * l, row, ql[l], 8);
    }
    SetCrumbs(tr, COL_QCR + 128, row, ql[16], 2);
    for (uint32_t k = 0; k < SECP_NUM_CARRIES; ++k) {
        SetCrumbs(tr, COL_CCR + SECP_CARRY_CRUMBS * k, row,
                  static_cast<uint64_t>(carries[k] + static_cast<int64_t>(SECP_CARRY_OFFSET)),
                  SECP_CARRY_CRUMBS);
    }
    return true;
}

//! Build one 8-row double-and-add block at `row0` for accumulator `acc` and
//! scalar bit `bit`. On success advances `acc` (unless read-out). Fails if the
//! step hits the affine-addition completeness edge (X3 == Gx).
bool BuildBlock(TraceCols& tr, uint32_t row0, AffinePoint& acc, int bit, bool advance)
{
    // ---- Compute the step values. ----
    const AffinePoint g = SecpGenerator();
    const U256 two_y = AddModP(acc.y, acc.y);
    if (two_y.w[0] == 0 && two_y.w[1] == 0 && two_y.w[2] == 0 && two_y.w[3] == 0) return false;
    const U256 x2 = MulModP(acc.x, acc.x);
    const U256 three_x2 = AddModP(AddModP(x2, x2), x2);
    const U256 lam_d = MulModP(three_x2, InvModP(two_y));
    const U256 x3 = SubModP(MulModP(lam_d, lam_d), AddModP(acc.x, acc.x));
    const U256 y3 = SubModP(MulModP(lam_d, SubModP(acc.x, x3)), acc.y);

    const U256 dxg = SubModP(g.x, x3);
    if (dxg.w[0] == 0 && dxg.w[1] == 0 && dxg.w[2] == 0 && dxg.w[3] == 0) return false;
    const U256 inv = InvModP(dxg);
    const U256 lam_a = MulModP(SubModP(g.y, y3), inv);
    const U256 x4 = SubModP(SubModP(MulModP(lam_a, lam_a), x3), g.x);
    const U256 y4 = SubModP(MulModP(lam_a, SubModP(x3, x4)), y3);

    // ---- Limb tables. ----
    uint16_t lx[16], ly[16], lld[16], lla[16], li[16], lx3[16], ly3[16], lx4[16], ly4[16];
    uint16_t zeros[16] = {0};
    U256ToLimbs16(acc.x, lx);
    U256ToLimbs16(acc.y, ly);
    U256ToLimbs16(lam_d, lld);
    U256ToLimbs16(lam_a, lla);
    U256ToLimbs16(inv, li);
    U256ToLimbs16(x3, lx3);
    U256ToLimbs16(y3, ly3);
    U256ToLimbs16(x4, lx4);
    U256ToLimbs16(y4, ly4);

    // ---- Fill register banks per row (liveness map in secp_air.h). ----
    for (uint32_t j = 0; j < SECP_ROWS_PER_STEP; ++j) {
        const uint32_t r = row0 + j;
        SetLimbs(tr, COL_X, r, lx);
        SetLimbs(tr, COL_Y, r, ly);
        SetLimbs(tr, COL_L, r, j < 4 ? lld : lla);
        SetLimbs(tr, COL_I, r, (j == 3 || j == 4) ? li : zeros);
        SetLimbs(tr, COL_X3, r, j >= 1 ? lx3 : zeros);
        SetLimbs(tr, COL_Y3, r, j >= 2 ? ly3 : zeros);
        SetLimbs(tr, COL_X4, r, j >= 5 ? lx4 : zeros);
        SetLimbs(tr, COL_Y4, r, j >= 6 ? ly4 : zeros);
        tr[COL_B][r] = (j == 7 && bit) ? Fp::One() : Fp::Zero();
        // Row 7 (select) has no chain: q'/carries/crumbs stay zero, which
        // satisfies the every-row recomposition and range constraints.
    }

    // ---- Chain witnesses for rows 0..6. ----
    const uint16_t* fresh[NUM_CHAIN_ROLES] = {lld, lx3, ly3, li, lla, lx4, ly4};
    for (uint32_t role = 0; role < NUM_CHAIN_ROLES; ++role) {
        const uint32_t r = row0 + role;
        IntRow ri;
        ri.banks[0] = lx;
        ri.banks[1] = ly;
        ri.banks[2] = role < 4 ? lld : lla;
        ri.banks[3] = (role == 3 || role == 4) ? li : zeros;
        ri.banks[4] = role >= 1 ? lx3 : zeros;
        ri.banks[5] = role >= 2 ? ly3 : zeros;
        ri.banks[6] = role >= 5 ? lx4 : zeros;
        ri.banks[7] = role >= 6 ? ly4 : zeros;
        if (!FillChainWitness(tr, r, role, ri, fresh[role])) return false;
    }

    if (advance) {
        if (bit) {
            acc.x = x4;
            acc.y = y4;
        } else {
            acc.x = x3;
            acc.y = y3;
        }
    }
    return true;
}

//! Native evaluation of every AIR constraint over the built trace with
//! fixed pseudo-random coefficients — the prover's fail-closed gate against
//! any witness/AIR divergence.
bool CheckTraceConstraints(const TraceCols& tr, uint32_t N)
{
    FiatShamirChannel seed;
    const unsigned char tag[] = "QSAVE/v1/secp-air-native-check";
    seed.Absorb(tag, sizeof(tag) - 1);
    SecpCoeffs co;
    SqueezeSecpCoeffs(seed, co);

    std::vector<Fp> cur(SECP_NUM_COLUMNS), nxt(SECP_NUM_COLUMNS);
    for (uint32_t r = 0; r < N; ++r) {
        const uint32_t rn = (r + 1) % N;
        for (uint32_t c = 0; c < SECP_NUM_COLUMNS; ++c) {
            cur[c] = tr[c][r];
            nxt[c] = tr[c][rn];
        }
        GatheredRow v{cur.data(), nxt.data()};
        Fp g[NUM_GROUPS];
        EvalConstraintGroups(co, v, g);
        if (!g[G_EVERY].IsZero()) return false;
        const uint32_t role = r % SECP_ROWS_PER_STEP;
        if (role < NUM_CHAIN_ROLES) {
            if (!g[G_ROLE0 + role].IsZero()) return false;
        } else {
            if (!g[G_ROLE7].IsZero()) return false;
            if (r != N - 1 && !g[G_SELECT].IsZero()) return false;
        }
    }
    return true;
}

} // namespace

SecpAirStats GetSecpAirStats()
{
    SecpAirStats s;
    s.num_columns = SECP_NUM_COLUMNS;
    // crumbs + q'/carry recomposition (every row) + chains + fresh
    // recomposition + copies + bit + select.
    s.transition_constraints = NUM_CRUMB_COLS + SECP_Q_LIMBS + SECP_NUM_CARRIES +
                               NUM_CHAIN_ROLES * SECP_CHAIN_POSITIONS +
                               NUM_CHAIN_ROLES * SECP_NUM_LIMBS +
                               NUM_COPIES * SECP_NUM_LIMBS + 1 + 2 * SECP_NUM_LIMBS;
    s.boundary_constraints = 4 * SECP_NUM_LIMBS;
    s.max_constraint_degree = 4; // the crumb range check
    s.rows_per_step = SECP_ROWS_PER_STEP;
    return s;
}

// ============================================================================
// The prover
// ============================================================================

std::vector<unsigned char> ProveSecpSpike(std::span<const unsigned char> k32,
                                          std::span<const unsigned char> binding32,
                                          uint32_t trace_length,
                                          std::array<unsigned char, 64>& point_out)
{
    if (k32.size() != 32 || binding32.size() != 32) return {};
    if (!IsPow2(trace_length) || trace_length < SECP_MIN_TRACE_LENGTH ||
        trace_length > SECP_MAX_TRACE_LENGTH) {
        return {};
    }
    const uint32_t N = trace_length;
    const uint32_t num_blocks = N / SECP_ROWS_PER_STEP;
    const uint32_t BITS = SecpScalarBits(N);
    const uint32_t FRI_LAYERS = CanonicalFriLayers(N);
    const uint64_t LDE = static_cast<uint64_t>(N) * SECP_BLOWUP_FACTOR;

    // The scalar must fit in BITS bits (BITS < 256 shapes only reach a
    // truncated ladder; the production shape's 511 bits cover any k).
    if (BITS < 256) {
        for (uint32_t bit = BITS; bit < 256; ++bit) {
            const uint32_t byte = 31 - bit / 8;
            if ((k32[byte] >> (bit % 8)) & 1) return {};
        }
    }

    // ----- Build the trace. -----
    TraceCols trace(SECP_NUM_COLUMNS);
    for (auto& col : trace) col.assign(N, Fp::Zero());

    AffinePoint acc = SecpGenerator();
    bool ok = true;
    for (uint32_t b = 0; b + 1 < num_blocks && ok; ++b) {
        // MSB-first bit b of the BITS-bit scalar: bit index (BITS - 1 - b).
        int bit = 0;
        const uint32_t bit_index = BITS - 1 - b;
        if (bit_index < 256) {
            const uint32_t byte = 31 - bit_index / 8;
            bit = (k32[byte] >> (bit_index % 8)) & 1;
        }
        ok = BuildBlock(trace, b * SECP_ROWS_PER_STEP, acc, bit, /*advance=*/true);
    }
    // Read-out block: same chains on the final accumulator, select excluded.
    if (ok) ok = BuildBlock(trace, (num_blocks - 1) * SECP_ROWS_PER_STEP, acc, 0, /*advance=*/false);
    if (!ok) {
        for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
        return {};
    }
    U256ToBytesBE(acc.x, point_out.data());
    U256ToBytesBE(acc.y, point_out.data() + 32);
    uint16_t px_limbs[SECP_NUM_LIMBS], py_limbs[SECP_NUM_LIMBS];
    U256ToLimbs16(acc.x, px_limbs);
    U256ToLimbs16(acc.y, py_limbs);

    // ----- THE PROVER GATE: native evaluation of every constraint. -----
    if (!CheckTraceConstraints(trace, N)) {
        for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
        return {};
    }

    // ----- Interpolate and low-degree extend (column-parallel). -----
    const Fp omega_trace = Fp::RootOfUnity(N);
    const Fp coset_shift = Fp(Fp::GENERATOR);

    std::vector<std::vector<Fp>> trace_polys(SECP_NUM_COLUMNS);
    std::vector<std::vector<Fp>> lde(SECP_NUM_COLUMNS);
    ParallelFor(SECP_NUM_COLUMNS, 2, [&](uint64_t cb, uint64_t ce) {
        for (uint64_t col = cb; col < ce; ++col) {
            trace_polys[col] = trace[col];
            stark::INTT(trace_polys[col], omega_trace);
            lde[col] =
                stark::EvaluateOnCoset(trace_polys[col], static_cast<uint32_t>(LDE), coset_shift);
        }
    });

    // ----- Trace commitment. -----
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> trace_leaves(LDE);
    ParallelFor(LDE, 1u << 14, [&](uint64_t b, uint64_t e) {
        std::vector<Fp> leaf_vals(SECP_NUM_COLUMNS);
        for (uint64_t i = b; i < e; ++i) {
            for (uint32_t col = 0; col < SECP_NUM_COLUMNS; ++col) leaf_vals[col] = lde[col][i];
            trace_leaves[i] = PoseidonHash(leaf_vals.data(), SECP_NUM_COLUMNS);
        }
        memory_cleanse(leaf_vals.data(), leaf_vals.size() * sizeof(Fp));
    });
    MerkleTree trace_tree = BuildMerkleParallel(trace_leaves);
    trace_leaves.clear();
    trace_leaves.shrink_to_fit();

    // ----- Fiat-Shamir: publics, trace commitment, coefficients. -----
    FiatShamirChannel channel;
    AbsorbPublicPreamble(channel, binding32, N, point_out);
    channel.AbsorbDigest(trace_tree.Root());

    SecpCoeffs coeffs;
    SqueezeSecpCoeffs(channel, coeffs);
    const std::vector<BoundaryPoint> boundary = SecpBoundaryPoints(px_limbs, py_limbs, coeffs, N);

    // ----- Constraint composition on the LDE coset. -----
    const Fp omega_lde = Fp::RootOfUnity(LDE);
    const uint32_t ROLE_PERIOD = SECP_ROWS_PER_STEP * SECP_BLOWUP_FACTOR;
    const Fp last_point = omega_trace.Pow(N - 1);

    std::vector<Fp> zh_inv(SECP_BLOWUP_FACTOR);
    std::vector<std::vector<Fp>> zrole_inv(NUM_ROLES, std::vector<Fp>(ROLE_PERIOD));
    {
        const Fp shift_n = coset_shift.Pow(N);
        const Fp w_n = omega_lde.Pow(N);
        Fp acc_p = shift_n;
        for (uint32_t k = 0; k < SECP_BLOWUP_FACTOR; ++k) {
            zh_inv[k] = acc_p - Fp::One();
            acc_p = acc_p * w_n;
        }
        BatchInverse(zh_inv);

        const Fp shift_n8 = coset_shift.Pow(N / SECP_ROWS_PER_STEP);
        const Fp w_n8 = omega_lde.Pow(N / SECP_ROWS_PER_STEP);
        for (uint32_t j = 0; j < NUM_ROLES; ++j) {
            const Fp cj = omega_trace.Pow((static_cast<uint64_t>(j) * N) / SECP_ROWS_PER_STEP);
            Fp a = shift_n8;
            for (uint32_t k = 0; k < ROLE_PERIOD; ++k) {
                zrole_inv[j][k] = a - cj;
                a = a * w_n8;
            }
            BatchInverse(zrole_inv[j]);
        }
    }

    std::vector<Fp> constraint_lde(LDE, Fp::Zero());
    {
        constexpr uint64_t CHUNK = 1u << 14;
        const uint64_t num_chunks = (LDE + CHUNK - 1) / CHUNK;
        ParallelFor(num_chunks, 2, [&](uint64_t cb, uint64_t ce) {
            std::vector<Fp> xs(CHUNK);
            std::vector<Fp> denom(CHUNK);
            std::vector<Fp> cur(SECP_NUM_COLUMNS), nxt(SECP_NUM_COLUMNS);
            for (uint64_t chunk_idx = cb; chunk_idx < ce; ++chunk_idx) {
                const uint64_t begin = chunk_idx * CHUNK;
                const uint64_t end = std::min(LDE, begin + CHUNK);
                const uint64_t n = end - begin;
                Fp x = coset_shift * omega_lde.Pow(begin);
                for (uint64_t j = 0; j < n; ++j) {
                    xs[j] = x;
                    x = x * omega_lde;
                }
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j;
                    const uint64_t next_i = (i + SECP_BLOWUP_FACTOR) % LDE;
                    for (uint32_t c = 0; c < SECP_NUM_COLUMNS; ++c) cur[c] = lde[c][i];
                    for (uint32_t c = 0; c < 2 * SECP_NUM_LIMBS * 4; ++c) nxt[c] = lde[c][next_i];
                    GatheredRow v{cur.data(), nxt.data()};
                    Fp g[NUM_GROUPS];
                    EvalConstraintGroups(coeffs, v, g);

                    Fp val = g[G_EVERY] * zh_inv[i % SECP_BLOWUP_FACTOR];
                    for (uint32_t role = 0; role < NUM_CHAIN_ROLES; ++role) {
                        val = val + g[G_ROLE0 + role] * zrole_inv[role][i % ROLE_PERIOD];
                    }
                    val = val + g[G_ROLE7] * zrole_inv[7][i % ROLE_PERIOD];
                    val = val + g[G_SELECT] * (xs[j] - last_point) * zrole_inv[7][i % ROLE_PERIOD];
                    constraint_lde[i] = val;
                }
                for (const BoundaryPoint& bp : boundary) {
                    const Fp point = omega_trace.Pow(bp.row);
                    for (uint64_t j = 0; j < n; ++j) denom[j] = xs[j] - point;
                    BatchInverse(std::span<Fp>(denom.data(), n));
                    for (uint64_t j = 0; j < n; ++j) {
                        const uint64_t i = begin + j;
                        constraint_lde[i] =
                            constraint_lde[i] +
                            bp.coeff * (lde[bp.col][i] - bp.expected) * denom[j];
                    }
                }
            }
            memory_cleanse(cur.data(), cur.size() * sizeof(Fp));
            memory_cleanse(nxt.data(), nxt.size() * sizeof(Fp));
        });
    }

    // ----- Constraint commitment. -----
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> constraint_leaves(LDE);
    ParallelFor(LDE, 1u << 14, [&](uint64_t b, uint64_t e) {
        for (uint64_t i = b; i < e; ++i) constraint_leaves[i] = PoseidonHash(&constraint_lde[i], 1);
    });
    MerkleTree constraint_tree = BuildMerkleParallel(constraint_leaves);
    constraint_leaves.clear();
    constraint_leaves.shrink_to_fit();

    channel.AbsorbDigest(constraint_tree.Root());
    const Fp z = channel.SqueezeField();
    const Fp z_g = z * omega_trace;

    // ----- OOD evaluations. -----
    std::vector<std::vector<Fp>> ood_trace(2, std::vector<Fp>(SECP_NUM_COLUMNS));
    ParallelFor(SECP_NUM_COLUMNS, 2, [&](uint64_t cb, uint64_t ce) {
        for (uint64_t col = cb; col < ce; ++col) {
            ood_trace[0][col] = stark::EvaluatePolynomial(trace_polys[col], z);
            ood_trace[1][col] = stark::EvaluatePolynomial(trace_polys[col], z_g);
        }
    });

    std::vector<Fp> constraint_coeffs = constraint_lde;
    stark::INTT(constraint_coeffs, omega_lde);
    {
        const Fp sinv = coset_shift.Inv();
        Fp sp = Fp::One();
        for (uint64_t i = 0; i < LDE; ++i) {
            constraint_coeffs[i] = constraint_coeffs[i] * sp;
            sp = sp * sinv;
        }
    }
    const Fp ood_constraint = stark::EvaluatePolynomial(constraint_coeffs, z);
    constraint_coeffs.clear();
    constraint_coeffs.shrink_to_fit();

    for (int f = 0; f < 2; ++f) {
        for (uint32_t c = 0; c < SECP_NUM_COLUMNS; ++c) channel.AbsorbFp(ood_trace[f][c]);
    }
    channel.AbsorbFp(ood_constraint);

    // ----- DEEP composition. -----
    std::vector<Fp> alphas(SECP_NUM_COLUMNS), betas(SECP_NUM_COLUMNS);
    for (auto& v : alphas) v = channel.SqueezeField();
    for (auto& v : betas) v = channel.SqueezeField();
    const Fp gamma = channel.SqueezeField();

    std::vector<Fp> deep_evals(LDE, Fp::Zero());
    {
        constexpr uint64_t CHUNK = 1u << 15;
        const uint64_t num_chunks = (LDE + CHUNK - 1) / CHUNK;
        ParallelFor(num_chunks, 2, [&](uint64_t cb, uint64_t ce) {
            std::vector<Fp> dz(CHUNK), dzg(CHUNK);
            for (uint64_t chunk_idx = cb; chunk_idx < ce; ++chunk_idx) {
                const uint64_t begin = chunk_idx * CHUNK;
                const uint64_t end = std::min(LDE, begin + CHUNK);
                const uint64_t n = end - begin;
                Fp x = coset_shift * omega_lde.Pow(begin);
                bool ok_chunk = true;
                for (uint64_t j = 0; j < n; ++j) {
                    dz[j] = x - z;
                    dzg[j] = x - z_g;
                    if (dz[j].IsZero() || dzg[j].IsZero()) ok_chunk = false;
                    x = x * omega_lde;
                }
                if (!ok_chunk) continue; // fail closed (verification will reject)
                BatchInverse(std::span<Fp>(dz.data(), n));
                BatchInverse(std::span<Fp>(dzg.data(), n));
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j;
                    Fp val = Fp::Zero();
                    for (uint32_t c = 0; c < SECP_NUM_COLUMNS; ++c) {
                        val = val + alphas[c] * (lde[c][i] - ood_trace[0][c]) * dz[j];
                        val = val + betas[c] * (lde[c][i] - ood_trace[1][c]) * dzg[j];
                    }
                    val = val + gamma * (constraint_lde[i] - ood_constraint) * dz[j];
                    deep_evals[i] = val;
                }
            }
        });
    }

    // ----- FRI folding. -----
    std::vector<Fp> cur_evals = std::move(deep_evals);
    uint64_t cur_size = LDE;
    Fp fri_shift = coset_shift;
    Fp fri_g = omega_lde;

    std::vector<MerkleTree> fri_trees;
    std::vector<std::vector<Fp>> fri_layer_evals;
    std::vector<Fp> fri_alphas;
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> fri_roots;
    fri_layer_evals.push_back(cur_evals);

    for (uint32_t layer = 0; layer < FRI_LAYERS; ++layer) {
        const uint64_t half = cur_size / 2;
        std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> pair_leaves(half);
        ParallelFor(half, 1u << 14, [&](uint64_t b, uint64_t e) {
            for (uint64_t j = b; j < e; ++j) {
                Fp pair[2] = {cur_evals[j], cur_evals[j + half]};
                pair_leaves[j] = PoseidonHash(pair, 2);
            }
        });
        fri_trees.push_back(BuildMerkleParallel(pair_leaves));
        fri_roots.push_back(fri_trees.back().Root());

        channel.AbsorbDigest(fri_roots.back());
        const Fp alpha = channel.SqueezeField();
        fri_alphas.push_back(alpha);

        std::vector<Fp> next_evals(half);
        const Fp fri_shift_inv = fri_shift.Inv();
        const Fp fri_g_inv = fri_g.Inv();
        ParallelFor(half, 1u << 14, [&](uint64_t b, uint64_t e) {
            Fp x_inv = fri_shift_inv * fri_g_inv.Pow(b);
            for (uint64_t j = b; j < e; ++j) {
                const Fp f_x = cur_evals[j];
                const Fp f_neg_x = cur_evals[j + half];
                const Fp even = (f_x + f_neg_x) * TWO_INV;
                const Fp odd = (f_x - f_neg_x) * TWO_INV * x_inv;
                next_evals[j] = even + alpha * odd;
                x_inv = x_inv * fri_g_inv;
            }
        });

        fri_layer_evals.push_back(next_evals);
        cur_evals = std::move(next_evals);
        cur_size = half;
        fri_g = fri_g * fri_g;
        fri_shift = fri_shift * fri_shift;
    }

    uint32_t final_poly_len = 0;
    auto cleanse_all = [&] {
        for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
        for (auto& poly : trace_polys) memory_cleanse(poly.data(), poly.size() * sizeof(Fp));
        for (auto& col : lde) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    };
    if (!stark::FinalFriPolynomialLength(static_cast<uint32_t>(cur_size), SECP_BLOWUP_FACTOR,
                                         final_poly_len)) {
        cleanse_all();
        return {};
    }
    std::vector<Fp> fri_final = cur_evals;
    stark::INTT(fri_final, Fp::RootOfUnity(cur_size));
    for (uint32_t i = 0; i < final_poly_len; ++i) channel.AbsorbFp(fri_final[i]);

    // ----- Grinding proof-of-work. -----
    uint64_t grinding_nonce = 0;
    while (channel.GrindingZeroBits(grinding_nonce) < SECP_GRINDING_BITS) ++grinding_nonce;
    channel.AbsorbGrindingNonce(grinding_nonce);

    // ----- Query indices (without replacement). -----
    std::vector<uint64_t> query_indices;
    query_indices.reserve(SECP_NUM_QUERIES);
    while (query_indices.size() < SECP_NUM_QUERIES) {
        const uint64_t idx = channel.SqueezeIndex(LDE);
        bool dup = false;
        for (uint64_t prev : query_indices) {
            if (prev == idx) { dup = true; break; }
        }
        if (!dup) query_indices.push_back(idx);
    }

    // ----- Serialize. -----
    std::vector<unsigned char> proof;
    proof.reserve(SecpProofExactLength(N));

    for (uint8_t b : SECP_PROOF_MAGIC) proof.push_back(b);
    WriteU8(proof, SECP_PROOF_VERSION);
    WriteU32LE(proof, N);
    WriteU32LE(proof, SECP_NUM_COLUMNS);
    WriteU32LE(proof, SECP_BLOWUP_FACTOR);
    WriteU32LE(proof, SECP_NUM_QUERIES);
    WriteU32LE(proof, FRI_LAYERS);
    WriteU64LE(proof, grinding_nonce);

    proof.insert(proof.end(), point_out.begin(), point_out.end());

    WriteDigest(proof, trace_tree.Root());
    WriteDigest(proof, constraint_tree.Root());
    for (int f = 0; f < 2; ++f) {
        for (uint32_t c = 0; c < SECP_NUM_COLUMNS; ++c) WriteFp(proof, ood_trace[f][c]);
    }
    WriteFp(proof, ood_constraint);
    for (uint32_t i = 0; i < FRI_LAYERS; ++i) WriteDigest(proof, fri_roots[i]);
    for (uint32_t i = 0; i < final_poly_len; ++i) WriteFp(proof, fri_final[i]);

    for (uint32_t q = 0; q < SECP_NUM_QUERIES; ++q) {
        const uint64_t idx = query_indices[q];
        for (uint32_t c = 0; c < SECP_NUM_COLUMNS; ++c) WriteFp(proof, lde[c][idx]);
        WriteMerklePathOut(proof, trace_tree.GetPath(static_cast<uint32_t>(idx)));
        WriteFp(proof, constraint_lde[idx]);
        WriteMerklePathOut(proof, constraint_tree.GetPath(static_cast<uint32_t>(idx)));

        uint64_t fri_idx = idx;
        uint64_t fri_domain = LDE;
        for (uint32_t layer = 0; layer < FRI_LAYERS; ++layer) {
            const uint64_t half = fri_domain / 2;
            const uint64_t sib_idx = (fri_idx < half) ? fri_idx + half : fri_idx - half;
            WriteFp(proof, fri_layer_evals[layer][fri_idx]);
            WriteFp(proof, fri_layer_evals[layer][sib_idx]);
            const uint64_t small_idx = fri_idx % half;
            WriteMerklePathOut(proof, fri_trees[layer].GetPath(static_cast<uint32_t>(small_idx)));
            fri_idx = small_idx;
            fri_domain = half;
        }
    }

    // ----- Cleanse secret-bearing buffers (the scalar is the witness). -----
    cleanse_all();

    return proof;
}

// ============================================================================
// The verifier
// ============================================================================

bool VerifySecpProofCore(const SecpStarkProof& proof, std::span<const unsigned char> binding32)
{
    // ----- 1. Parameter validation. -----
    if (!ValidateSecpParams(proof)) return false;
    if (binding32.size() != 32) return false;
    if (proof.queries.size() != proof.num_queries) return false;
    if (proof.ood_trace_evals.size() != 2) return false;
    for (const auto& frame : proof.ood_trace_evals) {
        if (frame.size() != proof.num_columns) return false;
    }
    if (proof.ood_constraint_evals.size() != 1) return false;
    if (proof.fri_commitments.size() != proof.fri_layers) return false;

    const uint32_t N = proof.trace_length;
    uint16_t px_limbs[SECP_NUM_LIMBS], py_limbs[SECP_NUM_LIMBS];
    {
        const U256 px = U256FromBytesBE(std::span<const unsigned char>(proof.point.data(), 32));
        const U256 py = U256FromBytesBE(std::span<const unsigned char>(proof.point.data() + 32, 32));
        U256ToLimbs16(px, px_limbs);
        U256ToLimbs16(py, py_limbs);
    }

    // ----- 2. Fiat-Shamir replay. -----
    FiatShamirChannel channel;
    AbsorbPublicPreamble(channel, binding32, N, proof.point);
    channel.AbsorbDigest(proof.trace_commitment);

    SecpCoeffs coeffs;
    SqueezeSecpCoeffs(channel, coeffs);
    const std::vector<BoundaryPoint> boundary = SecpBoundaryPoints(px_limbs, py_limbs, coeffs, N);

    channel.AbsorbDigest(proof.constraint_commitment);
    const Fp z = channel.SqueezeField();
    const Fp g = Fp::RootOfUnity(N);
    const Fp z_g = z * g;

    for (const auto& frame : proof.ood_trace_evals) {
        for (const Fp& val : frame) channel.AbsorbFp(val);
    }
    channel.AbsorbFp(proof.ood_constraint_evals[0]);

    // ----- 3. The composition identity at the OOD point. -----
    {
        GatheredRow v{proof.ood_trace_evals[0].data(), proof.ood_trace_evals[1].data()};
        Fp grp[NUM_GROUPS];
        EvalConstraintGroups(coeffs, v, grp);

        const Fp zh = z.Pow(N) - Fp::One();
        if (zh.IsZero()) return false;
        Fp expected = grp[G_EVERY] * zh.Inv();
        for (uint32_t role = 0; role < NUM_ROLES; ++role) {
            const Fp cj = g.Pow((static_cast<uint64_t>(role) * N) / SECP_ROWS_PER_STEP);
            const Fp zr = z.Pow(N / SECP_ROWS_PER_STEP) - cj;
            if (zr.IsZero()) return false;
            const Fp zr_inv = zr.Inv();
            if (role < NUM_CHAIN_ROLES) {
                expected = expected + grp[G_ROLE0 + role] * zr_inv;
            } else {
                expected = expected + grp[G_ROLE7] * zr_inv;
                expected = expected + grp[G_SELECT] * (z - g.Pow(N - 1)) * zr_inv;
            }
        }
        for (const BoundaryPoint& bp : boundary) {
            const Fp denom = z - g.Pow(bp.row);
            if (denom.IsZero()) return false;
            expected = expected +
                       bp.coeff * (proof.ood_trace_evals[0][bp.col] - bp.expected) * denom.Inv();
        }
        if (expected != proof.ood_constraint_evals[0]) return false;
    }

    // ----- 4. DEEP challenges, FRI transcript, grinding, queries. -----
    std::vector<Fp> alphas, betas, gammas;
    alphas.reserve(proof.num_columns);
    betas.reserve(proof.num_columns);
    for (uint32_t i = 0; i < proof.num_columns; ++i) alphas.push_back(channel.SqueezeField());
    for (uint32_t i = 0; i < proof.num_columns; ++i) betas.push_back(channel.SqueezeField());
    gammas.push_back(channel.SqueezeField());

    std::vector<Fp> fri_alphas;
    fri_alphas.reserve(proof.fri_layers);
    for (uint32_t i = 0; i < proof.fri_layers; ++i) {
        channel.AbsorbDigest(proof.fri_commitments[i]);
        fri_alphas.push_back(channel.SqueezeField());
    }
    for (const Fp& coeff : proof.fri_final_coeffs) channel.AbsorbFp(coeff);

    if (channel.GrindingZeroBits(proof.grinding_nonce) < SECP_GRINDING_BITS) return false;
    channel.AbsorbGrindingNonce(proof.grinding_nonce);

    const uint64_t lde_domain_size = static_cast<uint64_t>(N) * proof.blowup_factor;
    const Fp g_lde = Fp::RootOfUnity(lde_domain_size);
    const Fp coset_shift = Fp::FromRaw(stark::COSET_SHIFT);

    if (lde_domain_size <= proof.num_queries) return false;
    std::vector<uint64_t> query_indices;
    query_indices.reserve(proof.num_queries);
    while (query_indices.size() < proof.num_queries) {
        const uint64_t idx = channel.SqueezeIndex(lde_domain_size);
        bool dup = false;
        for (uint64_t prev : query_indices) {
            if (prev == idx) { dup = true; break; }
        }
        if (!dup) query_indices.push_back(idx);
    }

    std::vector<Fp> deep_values;
    deep_values.reserve(proof.num_queries);
    for (uint32_t q = 0; q < proof.num_queries; ++q) {
        const QueryProof& qp = proof.queries[q];
        const uint64_t idx = query_indices[q];
        if (qp.trace_values.size() != proof.num_columns) return false;

        const auto trace_leaf = PoseidonHash(qp.trace_values.data(), qp.trace_values.size());
        if (!VerifyMerklePathLocal(proof.trace_commitment, idx, trace_leaf, qp.trace_path)) {
            return false;
        }
        const auto constraint_leaf = PoseidonHash(&qp.constraint_value, 1);
        if (!VerifyMerklePathLocal(proof.constraint_commitment, idx, constraint_leaf,
                                   qp.constraint_path)) {
            return false;
        }

        const Fp x = coset_shift * g_lde.Pow(idx);
        Fp deep_val;
        if (!ComputeDeepValueLocal(qp.trace_values, qp.constraint_value, proof.ood_trace_evals,
                                   proof.ood_constraint_evals, x, z, z_g, alphas, betas, gammas,
                                   deep_val)) {
            return false;
        }
        deep_values.push_back(deep_val);
    }

    return VerifyFRILocal(proof, fri_alphas, query_indices, deep_values, lde_domain_size,
                          coset_shift);
}

} // namespace QSAVE::seedproof::secpspike
