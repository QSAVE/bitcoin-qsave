// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE SHA-256 / SHA-512 / HMAC-SHA512 AIR, prover + verifier in the STK2
// machinery. See sha_air.h for the AIR and the honest-scope note.
//
// RELATION TO THE STK2 / secp_air FILES: the Merkle-path / FRI-fold / DEEP / reader /
// parallel helpers below are deliberate LOCAL COPIES of secp_air.cpp's
// file-static helpers (themselves copies of the STK2 prover's). Each proof
// format carries its own copies. Keep behaviour byte-equivalent.

#include <consensus/qsave/seedproof/sha_air.h>

#include <consensus/qsave/stark/merkle.h>
#include <consensus/qsave/stark/ntt.h>
#include <consensus/qsave/stark/transcript.h>

#include <crypto/hmac_sha512.h>
#include <crypto/sha256.h>
#include <crypto/sha512.h>
#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstring>
#include <functional>
#include <thread>
#include <vector>

namespace QSAVE::seedproof::shaair {

using stark::Fp;
using stark::FiatShamirChannel;
using stark::FriQueryLayer;
using stark::MerklePath;
using stark::MerkleTree;
using stark::PoseidonHash;
using stark::PoseidonMerkleHash;
using stark::QueryProof;

namespace {

constexpr char TRANSCRIPT_TAG[] = "QSAVE/v1/sha-air-a1-transcript";
constexpr size_t SHA_MAX_PROOF_BYTES = 1u << 24;

bool IsPow2(uint32_t n) { return n > 0 && (n & (n - 1)) == 0; }
uint32_t Log2Exact(uint64_t n)
{
    uint32_t l = 0;
    while (n > 1) { n >>= 1; ++l; }
    return l;
}
uint32_t NextPow2(uint32_t n)
{
    uint32_t p = 1;
    while (p < n) p <<= 1;
    return p;
}
uint32_t CanonicalFriLayers(uint32_t trace_len)
{
    uint32_t layers = 0;
    for (uint32_t t = trace_len; t > 2; t /= 2) ++layers;
    return layers;
}

// ============================================================================
// SHA constants (FIPS 180-4)
// ============================================================================

constexpr uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

constexpr uint32_t IV256[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                               0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

constexpr uint64_t K512[80] = {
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
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL};

constexpr uint64_t IV512[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
                               0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
                               0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};

// ============================================================================
// Variant parameters
// ============================================================================

struct VParams {
    ShaVariant variant;
    uint32_t WB;      //!< word bits (32 or 64)
    uint32_t HB;      //!< 32-bit half-limbs per word (1 or 2)
    uint32_t ROUNDS;  //!< compression rounds
    uint32_t ROWS;    //!< rows per block (ROUNDS rounded to a power of two)
    uint32_t NUM_COLUMNS;
    uint32_t NUM_CTRL;
    // rotation/shift amounts: {Sigma0 r0,r1,r2}, {Sigma1}, {sigma0 r0,r1,shr}, {sigma1 r0,r1,shr}
    uint32_t BS0[3], BS1[3], SS0[3], SS1[3];
};

VParams MakeParams(ShaVariant v)
{
    VParams p{};
    p.variant = v;
    if (v == ShaVariant::SHA256) {
        p.WB = 32; p.HB = 1; p.ROUNDS = 64; p.ROWS = 64;
        p.BS0[0]=2; p.BS0[1]=13; p.BS0[2]=22;
        p.BS1[0]=6; p.BS1[1]=11; p.BS1[2]=25;
        p.SS0[0]=7; p.SS0[1]=18; p.SS0[2]=3;
        p.SS1[0]=17; p.SS1[1]=19; p.SS1[2]=10;
    } else {
        p.WB = 64; p.HB = 2; p.ROUNDS = 80; p.ROWS = 128;
        p.BS0[0]=28; p.BS0[1]=34; p.BS0[2]=39;
        p.BS1[0]=14; p.BS1[1]=18; p.BS1[2]=41;
        p.SS0[0]=1; p.SS0[1]=8; p.SS0[2]=7;
        p.SS1[0]=19; p.SS1[1]=61; p.SS1[2]=6;
    }
    p.NUM_COLUMNS = 33 * p.HB + 8 * p.WB;
    p.NUM_CTRL = 6 * p.HB + 3;
    return p;
}

// ----- committed column map (functions of HB, WB) -----
inline uint32_t COL_IS(const VParams& p) { (void)p; return 0; }
inline uint32_t COL_OS(const VParams& p) { return 8 * p.HB; }
inline uint32_t COL_BITS(const VParams& p) { return 16 * p.HB; }         // 8 banks x WB
inline uint32_t COL_T1(const VParams& p) { return 16 * p.HB + 8 * p.WB; } // HB
inline uint32_t COL_T2(const VParams& p) { return COL_T1(p) + p.HB; }     // HB
inline uint32_t COL_CARRY(const VParams& p) { return COL_T2(p) + p.HB; }  // 5 banks x 3*HB
// bit bank order: 0=a 1=b 2=c 3=e 4=f 5=g 6=wm2 7=wm15
// carry bank order: 0=cT1 1=cT2 2=cA 3=cE 4=cSig ; each limb has 3 bits

// ----- public control column map -----
inline uint32_t CTRL_K(const VParams&) { return 0; }
inline uint32_t CTRL_W(const VParams& p) { return p.HB; }
inline uint32_t CTRL_WM2(const VParams& p) { return 2 * p.HB; }
inline uint32_t CTRL_WM7(const VParams& p) { return 3 * p.HB; }
inline uint32_t CTRL_WM15(const VParams& p) { return 4 * p.HB; }
inline uint32_t CTRL_WM16(const VParams& p) { return 5 * p.HB; }
inline uint32_t CTRL_SELNOTLAST(const VParams& p) { return 6 * p.HB; }
inline uint32_t CTRL_SELSCHED(const VParams& p) { return 6 * p.HB + 1; }
inline uint32_t CTRL_SELACTIVE(const VParams& p) { return 6 * p.HB + 2; }

// ============================================================================
// Powers of two as field elements
// ============================================================================
struct PowTab {
    Fp p2[33]; //!< 2^0 .. 2^32
    Fp two32;
    PowTab()
    {
        Fp f = Fp::One();
        for (int i = 0; i < 33; ++i) { p2[i] = f; f = f + f; }
        two32 = p2[32];
    }
};
const PowTab& Pows()
{
    static const PowTab t;
    return t;
}

// ============================================================================
// Out-of-circuit reference: block list construction and compression
// ============================================================================

struct ShaBlock {
    uint64_t Hin[8];
    uint64_t M[16];
};

inline uint64_t Mask(const VParams& p) { return p.WB == 64 ? ~0ULL : 0xFFFFFFFFULL; }
inline uint64_t Rotr(uint64_t x, uint32_t n, uint32_t WB) { return ((x >> n) | (x << (WB - n))) & (WB == 64 ? ~0ULL : 0xFFFFFFFFULL); }
inline uint64_t Shr(uint64_t x, uint32_t n) { return x >> n; }

//! Full (unreduced) round outputs, used both by the reference and to fill the
//! witness. Computes the schedule word by word into W[0..ROUNDS-1].
void ExpandSchedule(const VParams& p, const uint64_t M[16], uint64_t W[])
{
    const uint64_t m = Mask(p);
    for (uint32_t t = 0; t < 16; ++t) W[t] = M[t] & m;
    for (uint32_t t = 16; t < p.ROUNDS; ++t) {
        const uint64_t x2 = W[t - 2], x15 = W[t - 15];
        const uint64_t s1 = (Rotr(x2, p.SS1[0], p.WB) ^ Rotr(x2, p.SS1[1], p.WB) ^ Shr(x2, p.SS1[2]));
        const uint64_t s0 = (Rotr(x15, p.SS0[0], p.WB) ^ Rotr(x15, p.SS0[1], p.WB) ^ Shr(x15, p.SS0[2]));
        W[t] = (s1 + W[t - 7] + s0 + W[t - 16]) & m;
    }
}

//! Run one compression on Hin with schedule W, return the post-feed-forward Hout
//! and the pre-feed-forward final state (a..h after ROUNDS rounds).
void Compress(const VParams& p, const uint64_t Hin[8], const uint64_t W[],
              uint64_t Hout[8], uint64_t finalstate[8])
{
    const uint64_t m = Mask(p);
    uint64_t s[8];
    for (int i = 0; i < 8; ++i) s[i] = Hin[i] & m;
    for (uint32_t t = 0; t < p.ROUNDS; ++t) {
        const uint64_t a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
        const uint64_t S1 = (Rotr(e, p.BS1[0], p.WB) ^ Rotr(e, p.BS1[1], p.WB) ^ Rotr(e, p.BS1[2], p.WB));
        const uint64_t ch = (e & f) ^ ((~e & m) & g);
        const uint64_t K = (p.variant == ShaVariant::SHA256) ? K256[t] : K512[t];
        const uint64_t t1 = (h + S1 + ch + K + W[t]) & m;
        const uint64_t S0 = (Rotr(a, p.BS0[0], p.WB) ^ Rotr(a, p.BS0[1], p.WB) ^ Rotr(a, p.BS0[2], p.WB));
        const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint64_t t2 = (S0 + maj) & m;
        s[7] = g; s[6] = f; s[5] = e; s[4] = (d + t1) & m;
        s[3] = c; s[2] = b; s[1] = a; s[0] = (t1 + t2) & m;
    }
    for (int i = 0; i < 8; ++i) { finalstate[i] = s[i]; Hout[i] = (Hin[i] + s[i]) & m; }
}

//! Standard message padding, then split into ShaBlocks with the Hin chained
//! from the IV (a single hash of `message`).
std::vector<ShaBlock> MessageBlocks(const VParams& p, std::span<const unsigned char> message)
{
    const uint32_t blocklen = p.WB == 32 ? 64 : 128;
    const uint32_t lenfield = p.WB == 32 ? 8 : 16;
    std::vector<unsigned char> m(message.begin(), message.end());
    const uint64_t bitlen = static_cast<uint64_t>(message.size()) * 8;
    m.push_back(0x80);
    while (m.size() % blocklen != blocklen - lenfield) m.push_back(0x00);
    // Big-endian bit length in the trailing lenfield bytes (high bytes zero).
    for (uint32_t i = 0; i < lenfield; ++i) {
        const uint32_t shift = (lenfield - 1 - i) * 8;
        const unsigned char byte = shift < 64 ? static_cast<unsigned char>((bitlen >> shift) & 0xFF) : 0;
        m.push_back(byte);
    }
    const uint32_t nblocks = static_cast<uint32_t>(m.size() / blocklen);
    std::vector<ShaBlock> blocks(nblocks);
    uint64_t H[8];
    for (int i = 0; i < 8; ++i) H[i] = (p.WB == 32) ? IV256[i] : IV512[i];
    const uint32_t wordbytes = p.WB / 8;
    for (uint32_t b = 0; b < nblocks; ++b) {
        for (int i = 0; i < 8; ++i) blocks[b].Hin[i] = H[i];
        for (uint32_t w = 0; w < 16; ++w) {
            uint64_t val = 0;
            for (uint32_t k = 0; k < wordbytes; ++k) {
                val = (val << 8) | m[b * blocklen + w * wordbytes + k];
            }
            blocks[b].M[w] = val;
        }
        uint64_t W[80], Hout[8], fs[8];
        ExpandSchedule(p, blocks[b].M, W);
        Compress(p, blocks[b].Hin, W, Hout, fs);
        for (int i = 0; i < 8; ++i) H[i] = Hout[i];
    }
    return blocks;
}

//! HMAC-SHA512 block list: inner blocks (chained) then outer blocks (chained).
std::vector<ShaBlock> HmacBlocks(std::span<const unsigned char> key,
                                 std::span<const unsigned char> data)
{
    const VParams p = MakeParams(ShaVariant::SHA512);
    // Key block: keys longer than 128 bytes are hashed first (RFC 2104).
    std::vector<unsigned char> k0(128, 0x00);
    if (key.size() > 128) {
        unsigned char kh[64];
        CSHA512().Write(key.data(), key.size()).Finalize(kh);
        std::memcpy(k0.data(), kh, 64);
    } else {
        std::memcpy(k0.data(), key.data(), key.size());
    }
    std::vector<unsigned char> ipad(128), opad(128);
    for (int i = 0; i < 128; ++i) { ipad[i] = k0[i] ^ 0x36; opad[i] = k0[i] ^ 0x5c; }

    std::vector<unsigned char> inner_msg(ipad);
    inner_msg.insert(inner_msg.end(), data.begin(), data.end());
    std::vector<ShaBlock> inner = MessageBlocks(p, inner_msg);
    // inner digest = Hout of the last inner block.
    uint64_t inner_digest_words[8];
    {
        uint64_t W[80], Hout[8], fs[8];
        ExpandSchedule(p, inner.back().M, W);
        Compress(p, inner.back().Hin, W, Hout, fs);
        for (int i = 0; i < 8; ++i) inner_digest_words[i] = Hout[i];
    }
    unsigned char inner_digest[64];
    for (int i = 0; i < 8; ++i) {
        for (int k = 0; k < 8; ++k) inner_digest[i * 8 + k] = static_cast<unsigned char>((inner_digest_words[i] >> (56 - 8 * k)) & 0xFF);
    }
    std::vector<unsigned char> outer_msg(opad);
    outer_msg.insert(outer_msg.end(), inner_digest, inner_digest + 64);
    std::vector<ShaBlock> outer = MessageBlocks(p, outer_msg);

    std::vector<ShaBlock> all;
    all.insert(all.end(), inner.begin(), inner.end());
    all.insert(all.end(), outer.begin(), outer.end());
    return all;
}

// ============================================================================
// Fiat-Shamir composition coefficients
// ============================================================================

uint32_t NumTransitionConstraints(const VParams& p) { return 8 * p.WB + 42 * p.HB; }

struct ShaCoeffs {
    std::vector<Fp> tc; //!< transition/local constraints (fixed count)
    std::vector<Fp> bc; //!< boundary constraints (runtime count)
};

void SqueezeShaCoeffs(FiatShamirChannel& channel, const VParams& p, uint32_t num_boundary,
                      ShaCoeffs& c)
{
    c.tc.resize(NumTransitionConstraints(p));
    for (auto& v : c.tc) v = channel.SqueezeField();
    c.bc.resize(num_boundary);
    for (auto& v : c.bc) v = channel.SqueezeField();
}

struct BoundaryPoint {
    uint32_t row;
    uint32_t col;
    Fp expected;
    Fp coeff;
};

//! Build the boundary set from the (public) block list, in a FIXED order.
std::vector<BoundaryPoint> ShaBoundaryPoints(const VParams& p, const std::vector<ShaBlock>& blocks,
                                             const std::vector<Fp>& bc)
{
    const uint64_t m = Mask(p);
    std::vector<BoundaryPoint> out;
    out.reserve(bc.size());
    size_t k = 0;
    for (uint32_t b = 0; b < blocks.size(); ++b) {
        const uint32_t row0 = b * p.ROWS;
        const uint32_t rowL = b * p.ROWS + (p.ROUNDS - 1);
        uint64_t W[80], Hout[8], fs[8];
        ExpandSchedule(p, blocks[b].M, W);
        Compress(p, blocks[b].Hin, W, Hout, fs);
        // IS(row0) = Hin
        for (uint32_t w = 0; w < 8; ++w) {
            for (uint32_t l = 0; l < p.HB; ++l) {
                const uint32_t half = static_cast<uint32_t>((blocks[b].Hin[w] >> (32 * l)) & 0xFFFFFFFF);
                out.push_back({row0, COL_IS(p) + w * p.HB + l, Fp(half), bc[k++]});
            }
        }
        // OS(last round) = finalstate = Hout - Hin (pre-feed-forward)
        for (uint32_t w = 0; w < 8; ++w) {
            const uint64_t fsw = (Hout[w] - blocks[b].Hin[w]) & m; // == fs[w]
            for (uint32_t l = 0; l < p.HB; ++l) {
                const uint32_t half = static_cast<uint32_t>((fsw >> (32 * l)) & 0xFFFFFFFF);
                out.push_back({rowL, COL_OS(p) + w * p.HB + l, Fp(half), bc[k++]});
            }
        }
    }
    return out;
}

//! Absorb the fixed public preamble: tag, binding, variant, trace length, digest.
void AbsorbPublicPreamble(FiatShamirChannel& channel, const VParams& p,
                          std::span<const unsigned char> binding32, uint32_t trace_length,
                          const std::vector<unsigned char>& digest)
{
    channel.Absorb(reinterpret_cast<const unsigned char*>(TRANSCRIPT_TAG), sizeof(TRANSCRIPT_TAG) - 1);
    channel.Absorb(binding32.data(), binding32.size());
    const uint8_t vb = static_cast<uint8_t>(p.variant);
    channel.Absorb(&vb, 1);
    unsigned char len_buf[4] = {static_cast<unsigned char>(trace_length & 0xFF),
                                static_cast<unsigned char>((trace_length >> 8) & 0xFF),
                                static_cast<unsigned char>((trace_length >> 16) & 0xFF),
                                static_cast<unsigned char>((trace_length >> 24) & 0xFF)};
    channel.Absorb(len_buf, 4);
    channel.Absorb(digest.data(), digest.size());
}

// ============================================================================
// The constraint visitor — shared by the composition (prover LDE + verifier
// OOD) and the prover's native self-check. Emits (selector, residual) pairs in
// a FIXED order matching the coefficient squeeze.
// ============================================================================

struct RowView {
    const VParams* p;
    const Fp* cur;
    const Fp* nxt;  //!< only the IS block (cols 0..8*HB-1) is required
    const Fp* ctrl; //!< control values at this row (verifier: at z)

    Fp Cur(uint32_t c) const { return cur[c]; }
    Fp Nxt(uint32_t c) const { return nxt[c]; }
    Fp Ctrl(uint32_t c) const { return ctrl[c]; }
    //! bit i of bit-bank k.
    Fp Bit(uint32_t bank, uint32_t i) const { return cur[COL_BITS(*p) + bank * p->WB + i]; }
    //! carry value: bank m, limb l (3 bits).
    Fp Carry(uint32_t bank, uint32_t l) const
    {
        const uint32_t base = COL_CARRY(*p) + bank * (3 * p->HB) + l * 3;
        const PowTab& pw = Pows();
        return cur[base] + pw.p2[1] * cur[base + 1] + pw.p2[2] * cur[base + 2];
    }
};

//! xor of three field bits.
inline Fp Xor3(Fp a, Fp b, Fp c)
{
    const Fp two(2), four(4);
    return a + b + c - two * (a * b + a * c + b * c) + four * (a * b * c);
}

//! Value of a rotate-xor Sigma function's `limb`-th 32-bit half, over bit-bank.
Fp SigmaHalf(const RowView& v, uint32_t bank, const uint32_t rot[3], uint32_t limb)
{
    const VParams& p = *v.p;
    const PowTab& pw = Pows();
    Fp acc = Fp::Zero();
    for (uint32_t j = 0; j < 32; ++j) {
        const uint32_t i = limb * 32 + j;
        const Fp ob = Xor3(v.Bit(bank, (i + rot[0]) % p.WB),
                           v.Bit(bank, (i + rot[1]) % p.WB),
                           v.Bit(bank, (i + rot[2]) % p.WB));
        acc = acc + pw.p2[j] * ob;
    }
    return acc;
}

//! Value of a small-sigma (two rotr + one shr) `limb`-th half.
Fp SmallSigmaHalf(const RowView& v, uint32_t bank, const uint32_t rs[3], uint32_t limb)
{
    const VParams& p = *v.p;
    const PowTab& pw = Pows();
    Fp acc = Fp::Zero();
    for (uint32_t j = 0; j < 32; ++j) {
        const uint32_t i = limb * 32 + j;
        const Fp r0 = v.Bit(bank, (i + rs[0]) % p.WB);
        const Fp r1 = v.Bit(bank, (i + rs[1]) % p.WB);
        const Fp sh = (i + rs[2] < p.WB) ? v.Bit(bank, i + rs[2]) : Fp::Zero();
        acc = acc + pw.p2[j] * Xor3(r0, r1, sh);
    }
    return acc;
}

//! Ch(e,f,g) half value: banks e=3, f=4, g=5.
Fp ChHalf(const RowView& v, uint32_t limb)
{
    const PowTab& pw = Pows();
    Fp acc = Fp::Zero();
    for (uint32_t j = 0; j < 32; ++j) {
        const uint32_t i = limb * 32 + j;
        const Fp e = v.Bit(3, i), f = v.Bit(4, i), g = v.Bit(5, i);
        acc = acc + pw.p2[j] * (e * f + (Fp::One() - e) * g);
    }
    return acc;
}

//! Maj(a,b,c) half value: banks a=0, b=1, c=2.
Fp MajHalf(const RowView& v, uint32_t limb)
{
    const PowTab& pw = Pows();
    const Fp two(2);
    Fp acc = Fp::Zero();
    for (uint32_t j = 0; j < 32; ++j) {
        const uint32_t i = limb * 32 + j;
        const Fp a = v.Bit(0, i), b = v.Bit(1, i), c = v.Bit(2, i);
        acc = acc + pw.p2[j] * (a * b + a * c + b * c - two * a * b * c);
    }
    return acc;
}

//! Recompose bit-bank `bank`'s `limb`-th half into a word value.
Fp RecompHalf(const RowView& v, uint32_t bank, uint32_t limb)
{
    const PowTab& pw = Pows();
    Fp acc = Fp::Zero();
    for (uint32_t j = 0; j < 32; ++j) acc = acc + pw.p2[j] * v.Bit(bank, limb * 32 + j);
    return acc;
}

//! Emit every transition/local constraint as (selector, residual) in fixed order.
template <typename Visitor>
void EmitConstraints(const RowView& v, Visitor&& emit)
{
    const VParams& p = *v.p;
    const PowTab& pw = Pows();
    const Fp one = Fp::One();
    const Fp two32 = pw.two32;
    const Fp selActive = v.Ctrl(CTRL_SELACTIVE(p));
    const Fp selSched = v.Ctrl(CTRL_SELSCHED(p));
    const Fp selNotLast = v.Ctrl(CTRL_SELNOTLAST(p));

    // 1. booleanity of word bits (8 banks x WB), sel = 1.
    for (uint32_t bank = 0; bank < 8; ++bank) {
        for (uint32_t i = 0; i < p.WB; ++i) {
            const Fp x = v.Bit(bank, i);
            emit(one, x * (x - one));
        }
    }
    // 2. booleanity of carry bits (5 banks x 3*HB), sel = 1.
    for (uint32_t bank = 0; bank < 5; ++bank) {
        for (uint32_t l = 0; l < p.HB; ++l) {
            for (uint32_t j = 0; j < 3; ++j) {
                const Fp x = v.Cur(COL_CARRY(p) + bank * (3 * p.HB) + l * 3 + j);
                emit(one, x * (x - one));
            }
        }
    }
    // 3. recomposition of state words a,b,c,e,f,g (banks 0,1,2,3,4,5 -> IS words 0,1,2,4,5,6).
    {
        const uint32_t wordOfBank[6] = {0, 1, 2, 4, 5, 6};
        for (uint32_t bk = 0; bk < 6; ++bk) {
            for (uint32_t l = 0; l < p.HB; ++l) {
                emit(selActive, v.Cur(COL_IS(p) + wordOfBank[bk] * p.HB + l) - RecompHalf(v, bk, l));
            }
        }
    }
    // 4. recomposition of schedule words wm2 (bank6), wm15 (bank7) against control.
    for (uint32_t l = 0; l < p.HB; ++l) {
        emit(selSched, v.Ctrl(CTRL_WM2(p) + l) - RecompHalf(v, 6, l));
    }
    for (uint32_t l = 0; l < p.HB; ++l) {
        emit(selSched, v.Ctrl(CTRL_WM15(p) + l) - RecompHalf(v, 7, l));
    }
    // 5. C_T1 per limb (T1 = h + Sigma1(e) + Ch + K + W), sel = selActive.
    {
        Fp carry_in = Fp::Zero();
        for (uint32_t l = 0; l < p.HB; ++l) {
            const Fp sig1 = SigmaHalf(v, 3, p.BS1, l);
            const Fp ch = ChHalf(v, l);
            const Fp sum = v.Cur(COL_IS(p) + 7 * p.HB + l) + sig1 + ch + v.Ctrl(CTRL_K(p) + l) +
                           v.Ctrl(CTRL_W(p) + l) + carry_in;
            const Fp cout = v.Carry(0, l);
            emit(selActive, sum - v.Cur(COL_T1(p) + l) - two32 * cout);
            carry_in = cout;
        }
    }
    // 6. C_T2 per limb (T2 = Sigma0(a) + Maj), sel = selActive.
    {
        Fp carry_in = Fp::Zero();
        for (uint32_t l = 0; l < p.HB; ++l) {
            const Fp sig0 = SigmaHalf(v, 0, p.BS0, l);
            const Fp maj = MajHalf(v, l);
            const Fp sum = sig0 + maj + carry_in;
            const Fp cout = v.Carry(1, l);
            emit(selActive, sum - v.Cur(COL_T2(p) + l) - two32 * cout);
            carry_in = cout;
        }
    }
    // 7. C_newA per limb (a' = T1 + T2), sel = selActive.
    {
        Fp carry_in = Fp::Zero();
        for (uint32_t l = 0; l < p.HB; ++l) {
            const Fp sum = v.Cur(COL_T1(p) + l) + v.Cur(COL_T2(p) + l) + carry_in;
            const Fp cout = v.Carry(2, l);
            emit(selActive, sum - v.Cur(COL_OS(p) + 0 * p.HB + l) - two32 * cout);
            carry_in = cout;
        }
    }
    // 8. C_newE per limb (e' = d + T1), sel = selActive.
    {
        Fp carry_in = Fp::Zero();
        for (uint32_t l = 0; l < p.HB; ++l) {
            const Fp sum = v.Cur(COL_IS(p) + 3 * p.HB + l) + v.Cur(COL_T1(p) + l) + carry_in;
            const Fp cout = v.Carry(3, l);
            emit(selActive, sum - v.Cur(COL_OS(p) + 4 * p.HB + l) - two32 * cout);
            carry_in = cout;
        }
    }
    // 9. state shift copies OS = IS (b<-a, c<-b, d<-c, f<-e, g<-f, h<-g), sel = selActive.
    {
        const uint32_t dst[6] = {1, 2, 3, 5, 6, 7};
        const uint32_t src[6] = {0, 1, 2, 4, 5, 6};
        for (uint32_t k = 0; k < 6; ++k) {
            for (uint32_t l = 0; l < p.HB; ++l) {
                emit(selActive, v.Cur(COL_OS(p) + dst[k] * p.HB + l) - v.Cur(COL_IS(p) + src[k] * p.HB + l));
            }
        }
    }
    // 10. C_sigma per limb (schedule recurrence), sel = selSched.
    {
        Fp carry_in = Fp::Zero();
        for (uint32_t l = 0; l < p.HB; ++l) {
            const Fp s1 = SmallSigmaHalf(v, 6, p.SS1, l);   // sigma1(W[t-2])
            const Fp s0 = SmallSigmaHalf(v, 7, p.SS0, l);   // sigma0(W[t-15])
            const Fp sum = s1 + v.Ctrl(CTRL_WM7(p) + l) + s0 + v.Ctrl(CTRL_WM16(p) + l) + carry_in;
            const Fp cout = v.Carry(4, l);
            emit(selSched, sum - v.Ctrl(CTRL_W(p) + l) - two32 * cout);
            carry_in = cout;
        }
    }
    // 11. transition: next.IS = cur.OS, sel = selNotLast.
    for (uint32_t w = 0; w < 8; ++w) {
        for (uint32_t l = 0; l < p.HB; ++l) {
            emit(selNotLast, v.Nxt(COL_IS(p) + w * p.HB + l) - v.Cur(COL_OS(p) + w * p.HB + l));
        }
    }
}

//! Composition accumulator: sum of tc[i] * selector * residual.
struct CompositionVisitor {
    const Fp* tc;
    size_t idx{0};
    Fp acc{Fp::Zero()};
    void operator()(Fp sel, Fp c) { acc = acc + tc[idx++] * (sel * c); }
};

//! Native self-check: every selector*residual must be zero.
struct CheckVisitor {
    bool ok{true};
    void operator()(Fp sel, Fp c) { if (!(sel * c).IsZero()) ok = false; }
};

// ============================================================================
// Local copies of the STK2/secp_air verifier + prover helpers
// ============================================================================

bool VerifyMerklePathLocal(const std::array<Fp, stark::POSEIDON_CAPACITY>& root, uint64_t index,
                           const std::array<Fp, stark::POSEIDON_CAPACITY>& leaf_hash,
                           const MerklePath& path)
{
    std::array<Fp, stark::POSEIDON_CAPACITY> current = leaf_hash;
    for (size_t i = 0; i < path.siblings.size(); ++i) {
        if (index & 1) current = PoseidonMerkleHash(path.siblings[i], current);
        else current = PoseidonMerkleHash(current, path.siblings[i]);
        index >>= 1;
    }
    for (int i = 0; i < stark::POSEIDON_CAPACITY; ++i) if (current[i] != root[i]) return false;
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

bool ComputeDeepValueLocal(const std::vector<Fp>& trace_at_x, Fp constraint_at_x,
                           const std::vector<std::vector<Fp>>& ood_trace,
                           const std::vector<Fp>& ood_constraint, Fp x, Fp z, Fp z_g,
                           const std::vector<Fp>& alphas, const std::vector<Fp>& betas,
                           const std::vector<Fp>& gammas, Fp& result)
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

bool VerifyFRILocal(const ShaStarkProof& proof, const std::vector<Fp>& fri_alphas,
                    const std::vector<uint64_t>& query_indices, const std::vector<Fp>& initial_values,
                    uint64_t domain_size, Fp coset_shift)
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
            if (idx < half) { f_x = f_at_idx; f_neg_x = f_at_sib; }
            else { f_x = f_at_sib; f_neg_x = f_at_idx; }
            Fp pair[2] = {f_x, f_neg_x};
            const auto leaf_hash = PoseidonHash(pair, 2);
            if (layer >= proof.fri_commitments.size()) return false;
            if (!VerifyMerklePathLocal(proof.fri_commitments[layer], small_idx, leaf_hash, fri_query.path)) return false;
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

void ParallelFor(uint64_t n, uint64_t serial_threshold, const std::function<void(uint64_t, uint64_t)>& fn)
{
    const uint64_t hw = std::max(1u, std::thread::hardware_concurrency());
    const uint64_t workers = std::min<uint64_t>(16, std::min<uint64_t>(hw, n == 0 ? 1 : n));
    if (workers <= 1 || n < serial_threshold) { fn(0, n); return; }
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
    for (size_t i = 0; i < vals.size(); ++i) { prefix[i] = acc; acc = acc * vals[i]; }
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
    if (tree.num_leaves == 0 || (tree.num_leaves & (tree.num_leaves - 1)) != 0) { tree.num_leaves = 0; return tree; }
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

// ----- serialization helpers -----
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
    for (const auto& s : path.siblings) WriteDigest(out, s);
}

class ShaProofReader {
    const unsigned char* m_data;
    size_t m_size;
    size_t m_pos{0};
public:
    explicit ShaProofReader(std::span<const unsigned char> data) : m_data(data.data()), m_size(data.size()) {}
    bool HasBytes(size_t n) const { return n <= m_size - m_pos; }
    size_t Remaining() const { return m_size - m_pos; }
    bool ReadBytes(unsigned char* out, size_t n) { if (!HasBytes(n)) return false; std::memcpy(out, m_data + m_pos, n); m_pos += n; return true; }
    bool ReadU8(uint8_t& out) { if (!HasBytes(1)) return false; out = m_data[m_pos++]; return true; }
    bool ReadU32LE(uint32_t& out) { if (!HasBytes(4)) return false; out = 0; for (int i = 3; i >= 0; --i) out = (out << 8) | m_data[m_pos + (size_t)i]; m_pos += 4; return true; }
    bool ReadU64LE(uint64_t& out) { if (!HasBytes(8)) return false; out = 0; for (int i = 7; i >= 0; --i) out = (out << 8) | m_data[m_pos + (size_t)i]; m_pos += 8; return true; }
    bool ReadFp(Fp& out) { if (!HasBytes(8)) return false; unsigned char buf[8]; std::memcpy(buf, m_data + m_pos, 8); m_pos += 8; return Fp::Deserialize(buf, out); }
    bool ReadDigest(std::array<Fp, stark::POSEIDON_CAPACITY>& out) { for (int i = 0; i < stark::POSEIDON_CAPACITY; ++i) if (!ReadFp(out[i])) return false; return true; }
    bool ReadMerklePathIn(MerklePath& path, uint32_t depth) { path.siblings.resize(depth); for (uint32_t i = 0; i < depth; ++i) if (!ReadDigest(path.siblings[i])) return false; return true; }
};

bool ValidateShaParams(const ShaStarkProof& p)
{
    if (p.variant > 1) return false;
    const VParams vp = MakeParams(static_cast<ShaVariant>(p.variant));
    if (!IsPow2(p.trace_length)) return false;
    if (p.trace_length < SHA_MIN_TRACE_LENGTH || p.trace_length > SHA_MAX_TRACE_LENGTH) return false;
    if (p.trace_length % vp.ROWS != 0) return false;
    if (p.num_columns != vp.NUM_COLUMNS) return false;
    if (p.blowup_factor != SHA_BLOWUP_FACTOR) return false;
    if (p.num_queries != SHA_NUM_QUERIES) return false;
    if (p.fri_layers == 0 || p.fri_layers != CanonicalFriLayers(p.trace_length)) return false;
    return true;
}

} // namespace

// ============================================================================
// Exact length + deserialization
// ============================================================================

uint32_t ShaTraceLength(ShaVariant variant, size_t msg_len)
{
    const VParams p = MakeParams(variant);
    const uint32_t blocklen = p.WB == 32 ? 64 : 128;
    const uint32_t lenfield = p.WB == 32 ? 8 : 16;
    const uint64_t padded = ((msg_len + 1 + lenfield + blocklen - 1) / blocklen) * blocklen;
    const uint32_t nblocks = static_cast<uint32_t>(padded / blocklen);
    const uint32_t bpad = NextPow2(nblocks == 0 ? 1 : nblocks);
    const uint64_t N = static_cast<uint64_t>(p.ROWS) * bpad;
    if (N < SHA_MIN_TRACE_LENGTH || N > SHA_MAX_TRACE_LENGTH) return 0;
    return static_cast<uint32_t>(N);
}

uint64_t ShaProofExactLength(ShaVariant variant, uint32_t trace_length)
{
    const VParams p = MakeParams(variant);
    if (!IsPow2(trace_length)) return 0;
    if (trace_length < SHA_MIN_TRACE_LENGTH || trace_length > SHA_MAX_TRACE_LENGTH) return 0;
    const uint32_t fri_layers = CanonicalFriLayers(trace_length);
    const uint64_t lde = static_cast<uint64_t>(trace_length) * SHA_BLOWUP_FACTOR;
    const uint32_t depth = Log2Exact(lde);
    uint32_t final_domain = 0;
    if (!stark::FinalFriDomainSize(static_cast<uint32_t>(lde), fri_layers, final_domain)) return 0;
    uint32_t final_len = 0;
    if (!stark::FinalFriPolynomialLength(final_domain, SHA_BLOWUP_FACTOR, final_len)) return 0;

    const uint64_t header = 4 + 1 + 1 + 4 * 5 + 8;
    const uint64_t publics = ShaDigestBytes(variant);
    const uint64_t commitments = 2 * 32;
    const uint64_t ood = (2ULL * p.NUM_COLUMNS + 1) * 8;
    const uint64_t fri_commits = static_cast<uint64_t>(fri_layers) * 32;
    const uint64_t fri_final = static_cast<uint64_t>(final_len) * 8;
    uint64_t per_query = static_cast<uint64_t>(p.NUM_COLUMNS) * 8 + static_cast<uint64_t>(depth) * 32;
    per_query += 16 + static_cast<uint64_t>(depth) * 32; // constraint_value + rand_value + path
    for (uint32_t l = 0; l < fri_layers; ++l) per_query += 2 * 8 + static_cast<uint64_t>(depth - 1 - l) * 32;
    return header + publics + commitments + ood + fri_commits + fri_final +
           static_cast<uint64_t>(SHA_NUM_QUERIES) * per_query;
}

bool DeserializeShaProof(std::span<const unsigned char> data, ShaStarkProof& proof)
{
    if (data.size() > SHA_MAX_PROOF_BYTES) return false;
    if (data.size() < 34) return false;
    ShaProofReader reader(data);
    unsigned char magic[4];
    if (!reader.ReadBytes(magic, 4)) return false;
    if (std::memcmp(magic, SHA_PROOF_MAGIC, 4) != 0) return false;
    uint8_t version = 0;
    if (!reader.ReadU8(version) || version != SHA_PROOF_VERSION) return false;
    if (!reader.ReadU8(proof.variant)) return false;
    if (proof.variant > 1) return false;
    if (!reader.ReadU32LE(proof.trace_length)) return false;
    if (!reader.ReadU32LE(proof.num_columns)) return false;
    if (!reader.ReadU32LE(proof.blowup_factor)) return false;
    if (!reader.ReadU32LE(proof.num_queries)) return false;
    if (!reader.ReadU32LE(proof.fri_layers)) return false;
    if (!reader.ReadU64LE(proof.grinding_nonce)) return false;

    const ShaVariant variant = static_cast<ShaVariant>(proof.variant);
    proof.digest.assign(ShaDigestBytes(variant), 0);
    if (!reader.ReadBytes(proof.digest.data(), proof.digest.size())) return false;

    if (!ValidateShaParams(proof)) return false;
    if (data.size() != ShaProofExactLength(variant, proof.trace_length)) return false;

    if (!reader.ReadDigest(proof.trace_commitment)) return false;
    if (!reader.ReadDigest(proof.constraint_commitment)) return false;

    proof.ood_trace_evals.assign(2, std::vector<Fp>(proof.num_columns));
    for (int f = 0; f < 2; ++f)
        for (uint32_t c = 0; c < proof.num_columns; ++c)
            if (!reader.ReadFp(proof.ood_trace_evals[f][c])) return false;
    proof.ood_constraint_evals.assign(1, Fp::Zero());
    if (!reader.ReadFp(proof.ood_constraint_evals[0])) return false;

    proof.fri_commitments.resize(proof.fri_layers);
    for (uint32_t i = 0; i < proof.fri_layers; ++i) if (!reader.ReadDigest(proof.fri_commitments[i])) return false;

    const uint64_t lde = static_cast<uint64_t>(proof.trace_length) * proof.blowup_factor;
    uint32_t final_domain = 0;
    if (!stark::FinalFriDomainSize(static_cast<uint32_t>(lde), proof.fri_layers, final_domain)) return false;
    uint32_t final_len = 0;
    if (!stark::FinalFriPolynomialLength(final_domain, proof.blowup_factor, final_len)) return false;
    proof.fri_final_coeffs.resize(final_len);
    for (uint32_t i = 0; i < final_len; ++i) if (!reader.ReadFp(proof.fri_final_coeffs[i])) return false;

    const uint32_t depth = Log2Exact(lde);
    proof.queries.resize(proof.num_queries);
    proof.query_rand_vals.resize(proof.num_queries);
    for (uint32_t q = 0; q < proof.num_queries; ++q) {
        QueryProof& qp = proof.queries[q];
        qp.trace_values.resize(proof.num_columns);
        for (uint32_t c = 0; c < proof.num_columns; ++c) if (!reader.ReadFp(qp.trace_values[c])) return false;
        if (!reader.ReadMerklePathIn(qp.trace_path, depth)) return false;
        if (!reader.ReadFp(qp.constraint_value)) return false;
        if (!reader.ReadFp(proof.query_rand_vals[q])) return false;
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
// Trace + control-column building (prover-side)
// ============================================================================

namespace {

using TraceCols = std::vector<std::vector<Fp>>;

//! Build the committed trace and the control column value vectors for a block
//! list, padded to `trace_length` rows (trailing inert blocks/rows are zero).
//! Returns false on any internal inconsistency (fail-closed).
bool BuildTrace(const VParams& p, const std::vector<ShaBlock>& blocks, uint32_t N,
                TraceCols& trace, TraceCols& ctrl)
{
    trace.assign(p.NUM_COLUMNS, std::vector<Fp>(N, Fp::Zero()));
    ctrl.assign(p.NUM_CTRL, std::vector<Fp>(N, Fp::Zero()));
    const uint64_t m = Mask(p);

    for (uint32_t b = 0; b < blocks.size(); ++b) {
        uint64_t W[80];
        ExpandSchedule(p, blocks[b].M, W);
        uint64_t s[8];
        for (int i = 0; i < 8; ++i) s[i] = blocks[b].Hin[i] & m;

        for (uint32_t t = 0; t < p.ROUNDS; ++t) {
            const uint32_t row = b * p.ROWS + t;
            const uint64_t a = s[0], bb = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];

            // --- committed IS ---
            const uint64_t ISvals[8] = {a, bb, c, d, e, f, g, h};
            for (uint32_t w = 0; w < 8; ++w)
                for (uint32_t l = 0; l < p.HB; ++l)
                    trace[COL_IS(p) + w * p.HB + l][row] = Fp(static_cast<uint32_t>((ISvals[w] >> (32 * l)) & 0xFFFFFFFF));

            // --- bit banks a,b,c,e,f,g ---
            const uint64_t bankWord[6] = {a, bb, c, e, f, g};
            for (uint32_t bk = 0; bk < 6; ++bk)
                for (uint32_t i = 0; i < p.WB; ++i)
                    trace[COL_BITS(p) + bk * p.WB + i][row] = Fp((bankWord[bk] >> i) & 1);
            // --- schedule bit banks wm2, wm15 (only meaningful when t>=16) ---
            const uint64_t wm2 = (t >= 16) ? W[t - 2] : 0;
            const uint64_t wm15 = (t >= 16) ? W[t - 15] : 0;
            for (uint32_t i = 0; i < p.WB; ++i) {
                trace[COL_BITS(p) + 6 * p.WB + i][row] = Fp((wm2 >> i) & 1);
                trace[COL_BITS(p) + 7 * p.WB + i][row] = Fp((wm15 >> i) & 1);
            }

            // --- round arithmetic (per-limb, matching the constraints) ---
            const uint64_t S1 = (Rotr(e, p.BS1[0], p.WB) ^ Rotr(e, p.BS1[1], p.WB) ^ Rotr(e, p.BS1[2], p.WB));
            const uint64_t ch = (e & f) ^ ((~e & m) & g);
            const uint64_t K = (p.variant == ShaVariant::SHA256) ? K256[t] : K512[t];
            const uint64_t S0 = (Rotr(a, p.BS0[0], p.WB) ^ Rotr(a, p.BS0[1], p.WB) ^ Rotr(a, p.BS0[2], p.WB));
            const uint64_t maj = (a & bb) ^ (a & c) ^ (bb & c);

            auto lo = [](uint64_t x) { return x & 0xFFFFFFFF; };
            auto hi = [](uint64_t x) { return (x >> 32) & 0xFFFFFFFF; };
            auto limbAdd = [&](std::initializer_list<uint64_t> addends, uint32_t carrybank, uint64_t outword[2]) {
                uint64_t cin = 0;
                for (uint32_t l = 0; l < p.HB; ++l) {
                    uint64_t sum = cin;
                    for (uint64_t x : addends) sum += (l == 0 ? lo(x) : hi(x));
                    outword[l] = sum & 0xFFFFFFFF;
                    const uint64_t cout = sum >> 32;
                    if (cout > 7) return false; // must fit 3 carry bits
                    for (uint32_t j = 0; j < 3; ++j)
                        trace[COL_CARRY(p) + carrybank * (3 * p.HB) + l * 3 + j][row] = Fp((cout >> j) & 1);
                    cin = cout;
                }
                return true;
            };

            uint64_t T1w[2] = {0, 0}, T2w[2] = {0, 0}, OSa[2] = {0, 0}, OSe[2] = {0, 0};
            if (!limbAdd({h, S1, ch, K, W[t]}, 0, T1w)) return false;
            if (!limbAdd({S0, maj}, 1, T2w)) return false;
            const uint64_t T1full = (p.HB == 2) ? (T1w[0] | (T1w[1] << 32)) : T1w[0];
            const uint64_t T2full = (p.HB == 2) ? (T2w[0] | (T2w[1] << 32)) : T2w[0];
            if (!limbAdd({T1full, T2full}, 2, OSa)) return false;
            if (!limbAdd({d, T1full}, 3, OSe)) return false;

            for (uint32_t l = 0; l < p.HB; ++l) {
                trace[COL_T1(p) + l][row] = Fp(static_cast<uint32_t>(T1w[l]));
                trace[COL_T2(p) + l][row] = Fp(static_cast<uint32_t>(T2w[l]));
            }

            // --- schedule carry (only for t>=16) ---
            if (t >= 16) {
                const uint64_t sig1 = (Rotr(wm2, p.SS1[0], p.WB) ^ Rotr(wm2, p.SS1[1], p.WB) ^ Shr(wm2, p.SS1[2]));
                const uint64_t sig0 = (Rotr(wm15, p.SS0[0], p.WB) ^ Rotr(wm15, p.SS0[1], p.WB) ^ Shr(wm15, p.SS0[2]));
                uint64_t dummy[2];
                if (!limbAdd({sig1, W[t - 7], sig0, W[t - 16]}, 4, dummy)) return false;
                // Consistency: recomputed W[t] must equal the schedule value.
                const uint64_t rec = (sig1 + W[t - 7] + sig0 + W[t - 16]) & m;
                if (rec != W[t]) return false;
            }

            // --- next state ---
            const uint64_t newe = (d + T1full) & m;
            const uint64_t newa = (T1full + T2full) & m;
            const uint64_t OSvals[8] = {newa, a, bb, c, newe, e, f, g};
            for (uint32_t w = 0; w < 8; ++w)
                for (uint32_t l = 0; l < p.HB; ++l)
                    trace[COL_OS(p) + w * p.HB + l][row] = Fp(static_cast<uint32_t>((OSvals[w] >> (32 * l)) & 0xFFFFFFFF));

            s[7] = g; s[6] = f; s[5] = e; s[4] = newe; s[3] = c; s[2] = bb; s[1] = a; s[0] = newa;

            // --- control columns ---
            for (uint32_t l = 0; l < p.HB; ++l) {
                ctrl[CTRL_K(p) + l][row] = Fp(static_cast<uint32_t>((K >> (32 * l)) & 0xFFFFFFFF));
                ctrl[CTRL_W(p) + l][row] = Fp(static_cast<uint32_t>((W[t] >> (32 * l)) & 0xFFFFFFFF));
                const uint64_t vm2 = (t >= 2) ? W[t - 2] : 0;
                const uint64_t vm7 = (t >= 7) ? W[t - 7] : 0;
                const uint64_t vm15 = (t >= 15) ? W[t - 15] : 0;
                const uint64_t vm16 = (t >= 16) ? W[t - 16] : 0;
                ctrl[CTRL_WM2(p) + l][row] = Fp(static_cast<uint32_t>((vm2 >> (32 * l)) & 0xFFFFFFFF));
                ctrl[CTRL_WM7(p) + l][row] = Fp(static_cast<uint32_t>((vm7 >> (32 * l)) & 0xFFFFFFFF));
                ctrl[CTRL_WM15(p) + l][row] = Fp(static_cast<uint32_t>((vm15 >> (32 * l)) & 0xFFFFFFFF));
                ctrl[CTRL_WM16(p) + l][row] = Fp(static_cast<uint32_t>((vm16 >> (32 * l)) & 0xFFFFFFFF));
            }
            ctrl[CTRL_SELACTIVE(p)][row] = Fp::One();
            ctrl[CTRL_SELSCHED(p)][row] = (t >= 16) ? Fp::One() : Fp::Zero();
            ctrl[CTRL_SELNOTLAST(p)][row] = (t + 1 < p.ROUNDS) ? Fp::One() : Fp::Zero();
        }
        // padding rows (SHA-512 rounds ROUNDS..ROWS-1) stay zero; selectors zero.
    }
    return true;
}

//! Native self-check of every constraint over the built trace (prover gate).
bool CheckTrace(const VParams& p, const TraceCols& trace, const TraceCols& ctrl, uint32_t N,
                const std::vector<BoundaryPoint>& boundary)
{
    std::vector<Fp> cur(p.NUM_COLUMNS), nxt(8 * p.HB), ctv(p.NUM_CTRL);
    for (uint32_t r = 0; r < N; ++r) {
        const uint32_t rn = (r + 1) % N;
        for (uint32_t c = 0; c < p.NUM_COLUMNS; ++c) cur[c] = trace[c][r];
        for (uint32_t c = 0; c < 8 * p.HB; ++c) nxt[c] = trace[c][rn];
        for (uint32_t c = 0; c < p.NUM_CTRL; ++c) ctv[c] = ctrl[c][r];
        RowView v{&p, cur.data(), nxt.data(), ctv.data()};
        CheckVisitor chk;
        EmitConstraints(v, chk);
        if (!chk.ok) return false;
    }
    for (const BoundaryPoint& bp : boundary) {
        if (trace[bp.col][bp.row] != bp.expected) return false;
    }
    return true;
}

} // namespace

ShaAirStats GetShaAirStats(ShaVariant variant)
{
    const VParams p = MakeParams(variant);
    ShaAirStats s;
    s.num_columns = p.NUM_COLUMNS;
    s.transition_constraints = NumTransitionConstraints(p);
    s.boundary_constraints = 16 * p.HB; // per real block
    s.max_constraint_degree = 4;        // sigma xor3 (deg 3) x selector (deg 1)
    s.rows_per_block = p.ROWS;
    return s;
}

// ============================================================================
// The prover (core)
// ============================================================================

namespace {

//! Derive a domain-separated 64-byte PRF key for SHA-AIR masking (trace blind
//! or FRI randomizer), keyed on public statement + secret message blocks LAST.
void ShaDeriveKey(const char* tag, size_t tag_len, const VParams& p, uint32_t N,
                  std::span<const unsigned char> binding32, const std::vector<ShaBlock>& blocks,
                  unsigned char out64[64])
{
    CSHA512 h;
    h.Write(reinterpret_cast<const unsigned char*>(tag), tag_len);
    const unsigned char v = static_cast<unsigned char>(p.variant);
    h.Write(&v, 1);
    const unsigned char nb[4] = {static_cast<unsigned char>(N & 0xFF), static_cast<unsigned char>((N >> 8) & 0xFF),
                                 static_cast<unsigned char>((N >> 16) & 0xFF), static_cast<unsigned char>((N >> 24) & 0xFF)};
    h.Write(nb, 4);
    h.Write(binding32.data(), binding32.size());
    for (const ShaBlock& blk : blocks) {
        for (int i = 0; i < 16; ++i) {
            unsigned char w[8];
            for (int b = 0; b < 8; ++b) w[b] = static_cast<unsigned char>((blk.M[i] >> (8 * b)) & 0xFF);
            h.Write(w, 8);
        }
    }
    h.Finalize(out64);
}

//! Trace column masking: M_c(x) = P_c(x) + r_c(x)*(x^N - 1), deg(r_c) = SHA_BLIND_DEGREE (64).
void ShaBlindColumn(std::vector<Fp>& coeffs, uint32_t N, const unsigned char blind_key[64], uint32_t col)
{
    const uint32_t B = SHA_BLIND_DEGREE;
    std::vector<Fp> rho(B + 1);
    uint32_t produced = 0, counter = 0;
    while (produced <= B) {
        const unsigned char msg[8] = {static_cast<unsigned char>(col & 0xFF), static_cast<unsigned char>((col >> 8) & 0xFF),
                                      static_cast<unsigned char>((col >> 16) & 0xFF), static_cast<unsigned char>((col >> 24) & 0xFF),
                                      static_cast<unsigned char>(counter & 0xFF), static_cast<unsigned char>((counter >> 8) & 0xFF),
                                      static_cast<unsigned char>((counter >> 16) & 0xFF), static_cast<unsigned char>((counter >> 24) & 0xFF)};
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

//! Generate FRI randomizer polynomial R(X) of degree < MAX_CONSTRAINT_DEGREE * N.
void ShaGenerateFriRandomizer(const unsigned char rand_key[64], uint32_t deg_bound, std::vector<Fp>& coeffs)
{
    coeffs.resize(deg_bound);
    uint32_t produced = 0, counter = 0;
    while (produced < deg_bound) {
        const unsigned char msg[4] = {static_cast<unsigned char>(counter & 0xFF), static_cast<unsigned char>((counter >> 8) & 0xFF),
                                      static_cast<unsigned char>((counter >> 16) & 0xFF), static_cast<unsigned char>((counter >> 24) & 0xFF)};
        unsigned char blk[CHMAC_SHA512::OUTPUT_SIZE];
        CHMAC_SHA512(rand_key, 64).Write(msg, sizeof(msg)).Finalize(blk);
        for (int k = 0; k < 8 && produced < deg_bound; ++k) {
            uint64_t v = 0;
            for (int b = 7; b >= 0; --b) v = (v << 8) | blk[8 * k + b];
            coeffs[produced++] = Fp(v);
        }
        memory_cleanse(blk, sizeof(blk));
        ++counter;
    }
}

std::vector<unsigned char> ProveCore(const VParams& p, const std::vector<ShaBlock>& blocks,
                                     std::span<const unsigned char> binding32,
                                     std::vector<unsigned char>& digest_out, bool blind = true)
{
    if (binding32.size() != 32 || blocks.empty()) return {};
    const uint32_t bpad = NextPow2(static_cast<uint32_t>(blocks.size()));
    const uint64_t Nbig = static_cast<uint64_t>(p.ROWS) * bpad;
    if (Nbig < SHA_MIN_TRACE_LENGTH || Nbig > SHA_MAX_TRACE_LENGTH) return {};
    const uint32_t N = static_cast<uint32_t>(Nbig);
    const uint32_t FRI_LAYERS = CanonicalFriLayers(N);
    const uint64_t LDE = static_cast<uint64_t>(N) * SHA_BLOWUP_FACTOR;

    // Digest = Hout of the last real block.
    {
        uint64_t W[80], Hout[8], fs[8];
        ExpandSchedule(p, blocks.back().M, W);
        Compress(p, blocks.back().Hin, W, Hout, fs);
        digest_out.assign(ShaDigestBytes(p.variant), 0);
        const uint32_t wordbytes = p.WB / 8;
        for (int i = 0; i < 8; ++i)
            for (uint32_t k = 0; k < wordbytes; ++k)
                digest_out[i * wordbytes + k] = static_cast<unsigned char>((Hout[i] >> (8 * (wordbytes - 1 - k))) & 0xFF);
    }

    TraceCols trace, ctrl;
    if (!BuildTrace(p, blocks, N, trace, ctrl)) return {};

    const uint32_t num_boundary = 16 * p.HB * static_cast<uint32_t>(blocks.size());

    // Fiat-Shamir coefficients are squeezed after the trace commitment; but we
    // need the boundary POINTS (rows/cols/expected) before then — build them
    // with placeholder coeffs, then overwrite coeffs after squeezing.
    std::vector<Fp> bc_placeholder(num_boundary, Fp::Zero());
    std::vector<BoundaryPoint> boundary = ShaBoundaryPoints(p, blocks, bc_placeholder);

    if (!CheckTrace(p, trace, ctrl, N, boundary)) return {};

    // ----- Interpolate + trace masking + LDE (committed trace, column-parallel). -----
    unsigned char blind_key[64], rand_key[64];
    if (blind) {
        static constexpr char kBlindTag[] = "QSAVE/v1/sha-air-blind/v1";
        static constexpr char kRandTag[] = "QSAVE/v1/sha-air-frirand/v1";
        ShaDeriveKey(kBlindTag, sizeof(kBlindTag) - 1, p, N, binding32, blocks, blind_key);
        ShaDeriveKey(kRandTag, sizeof(kRandTag) - 1, p, N, binding32, blocks, rand_key);
    }
    const Fp omega_trace = Fp::RootOfUnity(N);
    const Fp coset_shift = Fp(Fp::GENERATOR);
    std::vector<std::vector<Fp>> trace_polys(p.NUM_COLUMNS);
    std::vector<std::vector<Fp>> lde(p.NUM_COLUMNS);
    ParallelFor(p.NUM_COLUMNS, 2, [&](uint64_t cb, uint64_t ce) {
        for (uint64_t col = cb; col < ce; ++col) {
            trace_polys[col] = trace[col];
            stark::INTT(trace_polys[col], omega_trace);
            if (blind) ShaBlindColumn(trace_polys[col], N, blind_key, static_cast<uint32_t>(col));
            lde[col] = stark::EvaluateOnCoset(trace_polys[col], static_cast<uint32_t>(LDE), coset_shift);
        }
    });
    if (blind) memory_cleanse(blind_key, 64);
    // Control columns LDE (not committed).
    std::vector<std::vector<Fp>> ctrl_polys(p.NUM_CTRL);
    std::vector<std::vector<Fp>> ctrl_lde(p.NUM_CTRL);
    ParallelFor(p.NUM_CTRL, 2, [&](uint64_t cb, uint64_t ce) {
        for (uint64_t col = cb; col < ce; ++col) {
            ctrl_polys[col] = ctrl[col];
            stark::INTT(ctrl_polys[col], omega_trace);
            ctrl_lde[col] = stark::EvaluateOnCoset(ctrl_polys[col], static_cast<uint32_t>(LDE), coset_shift);
        }
    });

    // ----- Trace commitment. -----
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> trace_leaves(LDE);
    ParallelFor(LDE, 1u << 14, [&](uint64_t b, uint64_t e) {
        std::vector<Fp> leaf(p.NUM_COLUMNS);
        for (uint64_t i = b; i < e; ++i) {
            for (uint32_t col = 0; col < p.NUM_COLUMNS; ++col) leaf[col] = lde[col][i];
            trace_leaves[i] = PoseidonHash(leaf.data(), p.NUM_COLUMNS);
        }
    });
    MerkleTree trace_tree = BuildMerkleParallel(trace_leaves);
    trace_leaves.clear(); trace_leaves.shrink_to_fit();

    // ----- Fiat-Shamir. -----
    FiatShamirChannel channel;
    AbsorbPublicPreamble(channel, p, binding32, N, digest_out);
    channel.AbsorbDigest(trace_tree.Root());
    ShaCoeffs coeffs;
    SqueezeShaCoeffs(channel, p, num_boundary, coeffs);
    boundary = ShaBoundaryPoints(p, blocks, coeffs.bc);

    // ----- Constraint composition on the LDE. -----
    const Fp omega_lde = Fp::RootOfUnity(LDE);
    std::vector<Fp> zh_inv(SHA_BLOWUP_FACTOR);
    {
        const Fp shift_n = coset_shift.Pow(N);
        const Fp w_n = omega_lde.Pow(N);
        Fp acc = shift_n;
        for (uint32_t k = 0; k < SHA_BLOWUP_FACTOR; ++k) { zh_inv[k] = acc - Fp::One(); acc = acc * w_n; }
        BatchInverse(zh_inv);
    }

    std::vector<Fp> constraint_lde(LDE, Fp::Zero());
    {
        constexpr uint64_t CHUNK = 1u << 14;
        const uint64_t num_chunks = (LDE + CHUNK - 1) / CHUNK;
        ParallelFor(num_chunks, 2, [&](uint64_t cb, uint64_t ce) {
            std::vector<Fp> xs(CHUNK), denom(CHUNK);
            std::vector<Fp> cur(p.NUM_COLUMNS), nxt(8 * p.HB), ctv(p.NUM_CTRL);
            for (uint64_t chunk_idx = cb; chunk_idx < ce; ++chunk_idx) {
                const uint64_t begin = chunk_idx * CHUNK;
                const uint64_t end = std::min(LDE, begin + CHUNK);
                const uint64_t n = end - begin;
                Fp x = coset_shift * omega_lde.Pow(begin);
                for (uint64_t j = 0; j < n; ++j) { xs[j] = x; x = x * omega_lde; }
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j;
                    const uint64_t next_i = (i + SHA_BLOWUP_FACTOR) % LDE;
                    for (uint32_t c = 0; c < p.NUM_COLUMNS; ++c) cur[c] = lde[c][i];
                    for (uint32_t c = 0; c < 8 * p.HB; ++c) nxt[c] = lde[c][next_i];
                    for (uint32_t c = 0; c < p.NUM_CTRL; ++c) ctv[c] = ctrl_lde[c][i];
                    RowView v{&p, cur.data(), nxt.data(), ctv.data()};
                    CompositionVisitor comp{coeffs.tc.data()};
                    EmitConstraints(v, comp);
                    constraint_lde[i] = comp.acc * zh_inv[i % SHA_BLOWUP_FACTOR];
                }
                for (const BoundaryPoint& bp : boundary) {
                    const Fp point = omega_trace.Pow(bp.row);
                    for (uint64_t j = 0; j < n; ++j) denom[j] = xs[j] - point;
                    BatchInverse(std::span<Fp>(denom.data(), n));
                    for (uint64_t j = 0; j < n; ++j) {
                        const uint64_t i = begin + j;
                        constraint_lde[i] = constraint_lde[i] + bp.coeff * (lde[bp.col][i] - bp.expected) * denom[j];
                    }
                }
            }
        });
    }

    // ----- FRI randomizer R(X) of degree < MAX_CONSTRAINT_DEGREE * N + Constraint commitment. -----
    std::vector<Fp> rand_lde;
    if (blind) {
        std::vector<Fp> rand_coeffs;
        ShaGenerateFriRandomizer(rand_key, stark::MAX_CONSTRAINT_DEGREE * N, rand_coeffs);
        memory_cleanse(rand_key, 64);
        rand_lde = stark::EvaluateOnCoset(rand_coeffs, static_cast<uint32_t>(LDE), coset_shift);
        memory_cleanse(rand_coeffs.data(), rand_coeffs.size() * sizeof(Fp));
    } else {
        rand_lde.assign(LDE, Fp::Zero());
    }
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> constraint_leaves(LDE);
    ParallelFor(LDE, 1u << 14, [&](uint64_t b, uint64_t e) {
        for (uint64_t i = b; i < e; ++i) {
            Fp pair[2] = {constraint_lde[i], rand_lde[i]};
            constraint_leaves[i] = PoseidonHash(pair, 2);
        }
    });
    MerkleTree constraint_tree = BuildMerkleParallel(constraint_leaves);
    constraint_leaves.clear(); constraint_leaves.shrink_to_fit();

    channel.AbsorbDigest(constraint_tree.Root());
    const Fp z = channel.SqueezeField();
    const Fp z_g = z * omega_trace;

    // ----- OOD evaluations. -----
    std::vector<std::vector<Fp>> ood_trace(2, std::vector<Fp>(p.NUM_COLUMNS));
    ParallelFor(p.NUM_COLUMNS, 2, [&](uint64_t cb, uint64_t ce) {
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
        for (uint64_t i = 0; i < LDE; ++i) { constraint_coeffs[i] = constraint_coeffs[i] * sp; sp = sp * sinv; }
    }
    const Fp ood_constraint = stark::EvaluatePolynomial(constraint_coeffs, z);
    constraint_coeffs.clear(); constraint_coeffs.shrink_to_fit();

    for (int f = 0; f < 2; ++f)
        for (uint32_t c = 0; c < p.NUM_COLUMNS; ++c) channel.AbsorbFp(ood_trace[f][c]);
    channel.AbsorbFp(ood_constraint);

    // ----- DEEP. -----
    std::vector<Fp> alphas(p.NUM_COLUMNS), betas(p.NUM_COLUMNS);
    for (auto& v : alphas) v = channel.SqueezeField();
    for (auto& v : betas) v = channel.SqueezeField();
    const Fp gamma = channel.SqueezeField();
    const Fp delta = channel.SqueezeField();
    if (delta.IsZero()) return {};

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
                for (uint64_t j = 0; j < n; ++j) { dz[j] = x - z; dzg[j] = x - z_g; if (dz[j].IsZero() || dzg[j].IsZero()) ok_chunk = false; x = x * omega_lde; }
                if (!ok_chunk) continue;
                BatchInverse(std::span<Fp>(dz.data(), n));
                BatchInverse(std::span<Fp>(dzg.data(), n));
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j;
                    Fp val = Fp::Zero();
                    for (uint32_t c = 0; c < p.NUM_COLUMNS; ++c) {
                        val = val + alphas[c] * (lde[c][i] - ood_trace[0][c]) * dz[j];
                        val = val + betas[c] * (lde[c][i] - ood_trace[1][c]) * dzg[j];
                    }
                    val = val + gamma * (constraint_lde[i] - ood_constraint) * dz[j];
                    val = val + delta * rand_lde[i];
                    deep_evals[i] = val;
                }
            }
        });
    }

    // ----- FRI. -----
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
            for (uint64_t j = b; j < e; ++j) { Fp pr[2] = {cur_evals[j], cur_evals[j + half]}; pair_leaves[j] = PoseidonHash(pr, 2); }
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
    if (!stark::FinalFriPolynomialLength(static_cast<uint32_t>(cur_size), SHA_BLOWUP_FACTOR, final_poly_len)) return {};
    std::vector<Fp> fri_final = cur_evals;
    stark::INTT(fri_final, Fp::RootOfUnity(cur_size));
    for (uint32_t i = 0; i < final_poly_len; ++i) channel.AbsorbFp(fri_final[i]);

    // ----- Grinding. -----
    uint64_t grinding_nonce = 0;
    while (channel.GrindingZeroBits(grinding_nonce) < SHA_GRINDING_BITS) ++grinding_nonce;
    channel.AbsorbGrindingNonce(grinding_nonce);

    // ----- Query indices. -----
    std::vector<uint64_t> query_indices;
    query_indices.reserve(SHA_NUM_QUERIES);
    while (query_indices.size() < SHA_NUM_QUERIES) {
        const uint64_t idx = channel.SqueezeIndex(LDE);
        bool dup = false;
        for (uint64_t prev : query_indices) if (prev == idx) { dup = true; break; }
        if (!dup) query_indices.push_back(idx);
    }

    // ----- Serialize. -----
    std::vector<unsigned char> proof;
    proof.reserve(ShaProofExactLength(p.variant, N));
    for (uint8_t b : SHA_PROOF_MAGIC) proof.push_back(b);
    WriteU8(proof, SHA_PROOF_VERSION);
    WriteU8(proof, static_cast<uint8_t>(p.variant));
    WriteU32LE(proof, N);
    WriteU32LE(proof, p.NUM_COLUMNS);
    WriteU32LE(proof, SHA_BLOWUP_FACTOR);
    WriteU32LE(proof, SHA_NUM_QUERIES);
    WriteU32LE(proof, FRI_LAYERS);
    WriteU64LE(proof, grinding_nonce);
    proof.insert(proof.end(), digest_out.begin(), digest_out.end());
    WriteDigest(proof, trace_tree.Root());
    WriteDigest(proof, constraint_tree.Root());
    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < p.NUM_COLUMNS; ++c) WriteFp(proof, ood_trace[f][c]);
    WriteFp(proof, ood_constraint);
    for (uint32_t i = 0; i < FRI_LAYERS; ++i) WriteDigest(proof, fri_roots[i]);
    for (uint32_t i = 0; i < final_poly_len; ++i) WriteFp(proof, fri_final[i]);
    for (uint32_t q = 0; q < SHA_NUM_QUERIES; ++q) {
        const uint64_t idx = query_indices[q];
        for (uint32_t c = 0; c < p.NUM_COLUMNS; ++c) WriteFp(proof, lde[c][idx]);
        WriteMerklePathOut(proof, trace_tree.GetPath(static_cast<uint32_t>(idx)));
        WriteFp(proof, constraint_lde[idx]);
        WriteFp(proof, rand_lde[idx]);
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

    memory_cleanse(rand_lde.data(), rand_lde.size() * sizeof(Fp));
    for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    for (auto& poly : trace_polys) memory_cleanse(poly.data(), poly.size() * sizeof(Fp));
    for (auto& col : lde) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    return proof;
}

//! Verifier core against a reconstructed block list.
bool VerifyCore(const ShaStarkProof& proof, const std::vector<ShaBlock>& blocks,
                std::span<const unsigned char> binding32)
{
    if (!ValidateShaParams(proof)) return false;
    if (binding32.size() != 32) return false;
    if (blocks.empty()) return false;
    const VParams p = MakeParams(static_cast<ShaVariant>(proof.variant));
    if (proof.queries.size() != proof.num_queries) return false;
    if (proof.ood_trace_evals.size() != 2) return false;
    for (const auto& frame : proof.ood_trace_evals) if (frame.size() != proof.num_columns) return false;
    if (proof.ood_constraint_evals.size() != 1) return false;
    if (proof.fri_commitments.size() != proof.fri_layers) return false;

    const uint32_t bpad = NextPow2(static_cast<uint32_t>(blocks.size()));
    if (static_cast<uint64_t>(p.ROWS) * bpad != proof.trace_length) return false;
    const uint32_t N = proof.trace_length;

    // Recompute the expected digest (Hout of the last real block) and check it.
    {
        std::vector<unsigned char> expect(ShaDigestBytes(p.variant), 0);
        uint64_t W[80], Hout[8], fs[8];
        ExpandSchedule(p, blocks.back().M, W);
        Compress(p, blocks.back().Hin, W, Hout, fs);
        const uint32_t wordbytes = p.WB / 8;
        for (int i = 0; i < 8; ++i)
            for (uint32_t k = 0; k < wordbytes; ++k)
                expect[i * wordbytes + k] = static_cast<unsigned char>((Hout[i] >> (8 * (wordbytes - 1 - k))) & 0xFF);
        if (proof.digest != expect) return false;
    }

    // Recompute control columns and evaluate them at z; recompute boundary set.
    TraceCols dummy_trace, ctrl;
    // Build only the control columns (reuse BuildTrace, discard committed trace).
    if (!BuildTrace(p, blocks, N, dummy_trace, ctrl)) return false;
    for (auto& col : dummy_trace) col.clear();
    dummy_trace.clear();

    const uint32_t num_boundary = 16 * p.HB * static_cast<uint32_t>(blocks.size());

    // Fiat-Shamir replay.
    FiatShamirChannel channel;
    AbsorbPublicPreamble(channel, p, binding32, N, proof.digest);
    channel.AbsorbDigest(proof.trace_commitment);
    ShaCoeffs coeffs;
    SqueezeShaCoeffs(channel, p, num_boundary, coeffs);
    const std::vector<BoundaryPoint> boundary = ShaBoundaryPoints(p, blocks, coeffs.bc);

    channel.AbsorbDigest(proof.constraint_commitment);
    const Fp z = channel.SqueezeField();
    const Fp g = Fp::RootOfUnity(N);
    const Fp z_g = z * g;

    for (const auto& frame : proof.ood_trace_evals) for (const Fp& val : frame) channel.AbsorbFp(val);
    channel.AbsorbFp(proof.ood_constraint_evals[0]);

    // Control values at z.
    const Fp omega_trace = Fp::RootOfUnity(N);
    std::vector<Fp> ctrl_at_z(p.NUM_CTRL);
    for (uint32_t c = 0; c < p.NUM_CTRL; ++c) {
        std::vector<Fp> poly = ctrl[c];
        stark::INTT(poly, omega_trace);
        ctrl_at_z[c] = stark::EvaluatePolynomial(poly, z);
    }

    // OOD composition identity.
    {
        RowView v{&p, proof.ood_trace_evals[0].data(), proof.ood_trace_evals[1].data(), ctrl_at_z.data()};
        CompositionVisitor comp{coeffs.tc.data()};
        EmitConstraints(v, comp);
        const Fp zh = z.Pow(N) - Fp::One();
        if (zh.IsZero()) return false;
        Fp expected = comp.acc * zh.Inv();
        for (const BoundaryPoint& bp : boundary) {
            const Fp denom = z - g.Pow(bp.row);
            if (denom.IsZero()) return false;
            expected = expected + bp.coeff * (proof.ood_trace_evals[0][bp.col] - bp.expected) * denom.Inv();
        }
        if (expected != proof.ood_constraint_evals[0]) return false;
    }

    // DEEP challenges + FRI transcript + grinding + queries.
    std::vector<Fp> alphas, betas, gammas;
    alphas.reserve(proof.num_columns); betas.reserve(proof.num_columns);
    for (uint32_t i = 0; i < proof.num_columns; ++i) alphas.push_back(channel.SqueezeField());
    for (uint32_t i = 0; i < proof.num_columns; ++i) betas.push_back(channel.SqueezeField());
    gammas.push_back(channel.SqueezeField());
    const Fp delta = channel.SqueezeField();
    if (delta.IsZero()) return false;
    if (proof.query_rand_vals.size() != proof.num_queries) return false;

    std::vector<Fp> fri_alphas;
    fri_alphas.reserve(proof.fri_layers);
    for (uint32_t i = 0; i < proof.fri_layers; ++i) { channel.AbsorbDigest(proof.fri_commitments[i]); fri_alphas.push_back(channel.SqueezeField()); }
    for (const Fp& coeff : proof.fri_final_coeffs) channel.AbsorbFp(coeff);

    if (channel.GrindingZeroBits(proof.grinding_nonce) < SHA_GRINDING_BITS) return false;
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
        for (uint64_t prev : query_indices) if (prev == idx) { dup = true; break; }
        if (!dup) query_indices.push_back(idx);
    }

    std::vector<Fp> deep_values;
    deep_values.reserve(proof.num_queries);
    for (uint32_t q = 0; q < proof.num_queries; ++q) {
        const QueryProof& qp = proof.queries[q];
        const uint64_t idx = query_indices[q];
        if (qp.trace_values.size() != proof.num_columns) return false;
        const auto trace_leaf = PoseidonHash(qp.trace_values.data(), qp.trace_values.size());
        if (!VerifyMerklePathLocal(proof.trace_commitment, idx, trace_leaf, qp.trace_path)) return false;
        Fp pair[2] = {qp.constraint_value, proof.query_rand_vals[q]};
        const auto constraint_leaf = PoseidonHash(pair, 2);
        if (!VerifyMerklePathLocal(proof.constraint_commitment, idx, constraint_leaf, qp.constraint_path)) return false;
        const Fp x = coset_shift * g_lde.Pow(idx);
        Fp deep_val;
        if (!ComputeDeepValueLocal(qp.trace_values, qp.constraint_value, proof.ood_trace_evals,
                                   proof.ood_constraint_evals, x, z, z_g, alphas, betas, gammas, deep_val))
            return false;
        deep_val = deep_val + delta * proof.query_rand_vals[q];
        deep_values.push_back(deep_val);
    }
    return VerifyFRILocal(proof, fri_alphas, query_indices, deep_values, lde_domain_size, coset_shift);
}

} // namespace

// ============================================================================
// Public API
// ============================================================================

std::vector<unsigned char> ProveSha(ShaVariant variant, std::span<const unsigned char> message,
                                    std::span<const unsigned char> binding32,
                                    std::vector<unsigned char>& digest_out)
{
    const VParams p = MakeParams(variant);
    const std::vector<ShaBlock> blocks = MessageBlocks(p, message);
    return ProveCore(p, blocks, binding32, digest_out, /*blind=*/true);
}

std::vector<unsigned char> ProveShaUnblinded_TESTONLY(ShaVariant variant, std::span<const unsigned char> message,
                                                      std::span<const unsigned char> binding32,
                                                      std::vector<unsigned char>& digest_out)
{
    const VParams p = MakeParams(variant);
    const std::vector<ShaBlock> blocks = MessageBlocks(p, message);
    return ProveCore(p, blocks, binding32, digest_out, /*blind=*/false);
}

bool ShaOodQueryPoints_TESTONLY(const ShaStarkProof& proof, std::span<const unsigned char> message,
                                std::span<const unsigned char> binding32, ShaOodQueryPoints& out)
{
    if (!ValidateShaParams(proof) || binding32.size() != 32) return false;
    const VParams p = MakeParams(static_cast<ShaVariant>(proof.variant));
    const std::vector<ShaBlock> blocks = MessageBlocks(p, message);
    if (blocks.empty()) return false;
    const uint32_t N = proof.trace_length;
    const uint32_t num_boundary = 16 * p.HB * static_cast<uint32_t>(blocks.size());

    FiatShamirChannel channel;
    AbsorbPublicPreamble(channel, p, binding32, N, proof.digest);
    channel.AbsorbDigest(proof.trace_commitment);
    ShaCoeffs coeffs;
    SqueezeShaCoeffs(channel, p, num_boundary, coeffs);
    channel.AbsorbDigest(proof.constraint_commitment);
    const Fp z = channel.SqueezeField();
    const Fp g = Fp::RootOfUnity(N);
    const Fp z_g = z * g;
    for (const auto& frame : proof.ood_trace_evals) for (const Fp& val : frame) channel.AbsorbFp(val);
    channel.AbsorbFp(proof.ood_constraint_evals[0]);
    for (uint32_t i = 0; i < proof.num_columns * 2; ++i) (void)channel.SqueezeField();
    (void)channel.SqueezeField(); // gamma
    const Fp delta = channel.SqueezeField();
    for (uint32_t i = 0; i < proof.fri_layers; ++i) {
        channel.AbsorbDigest(proof.fri_commitments[i]);
        (void)channel.SqueezeField();
    }
    for (const Fp& coeff : proof.fri_final_coeffs) channel.AbsorbFp(coeff);
    if (channel.GrindingZeroBits(proof.grinding_nonce) < SHA_GRINDING_BITS) return false;
    channel.AbsorbGrindingNonce(proof.grinding_nonce);

    const uint64_t lde = static_cast<uint64_t>(N) * proof.blowup_factor;
    const Fp g_lde = Fp::RootOfUnity(lde);
    const Fp coset_shift = Fp::FromRaw(stark::COSET_SHIFT);
    out = ShaOodQueryPoints{};
    out.z = z; out.z_g = z_g; out.omega_trace = g; out.delta = delta;
    out.rand_vals = proof.query_rand_vals;
    out.fri_final_coeffs = proof.fri_final_coeffs;
    std::vector<uint64_t> qidx;
    while (qidx.size() < proof.num_queries) {
        const uint64_t idx = channel.SqueezeIndex(lde);
        bool dup = false;
        for (uint64_t prev : qidx) if (prev == idx) { dup = true; break; }
        if (!dup) { qidx.push_back(idx); out.query_x.push_back(coset_shift * g_lde.Pow(idx)); }
    }
    return true;
}

std::vector<unsigned char> ProveHmacSha512(std::span<const unsigned char> key,
                                           std::span<const unsigned char> data,
                                           std::span<const unsigned char> binding32,
                                           std::vector<unsigned char>& mac_out)
{
    const VParams p = MakeParams(ShaVariant::SHA512);
    const std::vector<ShaBlock> blocks = HmacBlocks(key, data);
    return ProveCore(p, blocks, binding32, mac_out);
}

bool VerifyShaProofCore(const ShaStarkProof& proof, std::span<const unsigned char> message,
                        std::span<const unsigned char> binding32)
{
    if (proof.variant > 1) return false;
    const VParams p = MakeParams(static_cast<ShaVariant>(proof.variant));
    const std::vector<ShaBlock> blocks = MessageBlocks(p, message);
    return VerifyCore(proof, blocks, binding32);
}

bool VerifyHmacSha512ProofCore(const ShaStarkProof& proof, std::span<const unsigned char> key,
                               std::span<const unsigned char> data,
                               std::span<const unsigned char> binding32)
{
    if (proof.variant != static_cast<uint8_t>(ShaVariant::SHA512)) return false;
    const std::vector<ShaBlock> blocks = HmacBlocks(key, data);
    return VerifyCore(proof, blocks, binding32);
}

// ============================================================================
// Read-only composition surface for private-input 1-block SHA-256 (Leaf STARK).
// ============================================================================
uint32_t Sha256NumTransitionConstraints()
{
    const VParams p = MakeParams(ShaVariant::SHA256);
    return NumTransitionConstraints(p);
}

const uint32_t* Sha256RoundConstants() { return K256; }
const uint32_t* Sha256Iv() { return IV256; }

bool Sha256BuildSingleBlockTrace(std::span<const unsigned char> msg, uint32_t target_rows,
                                 std::vector<std::vector<Fp>>& trace_289,
                                 std::vector<uint32_t>& w_sched_64,
                                 std::array<unsigned char, 32>& digest_out)
{
    if (msg.size() > 55 || target_rows < SHA256_ROWS_PER_BLOCK || !IsPow2(target_rows)) return false;
    const VParams p = MakeParams(ShaVariant::SHA256);
    const std::vector<ShaBlock> blocks = MessageBlocks(p, msg);
    if (blocks.size() != 1) return false;

    uint64_t W64[80], Hout[8], fs[8];
    ExpandSchedule(p, blocks[0].M, W64);
    Compress(p, blocks[0].Hin, W64, Hout, fs);
    w_sched_64.resize(64);
    for (int t = 0; t < 64; ++t) w_sched_64[t] = static_cast<uint32_t>(W64[t]);
    for (int i = 0; i < 8; ++i)
        for (int k = 0; k < 4; ++k)
            digest_out[i * 4 + k] = static_cast<unsigned char>((Hout[i] >> (8 * (3 - k))) & 0xFF);

    TraceCols t64, ctrl64;
    if (!BuildTrace(p, blocks, SHA256_ROWS_PER_BLOCK, t64, ctrl64)) return false;
    trace_289.assign(SHA256_NUM_COLUMNS, std::vector<Fp>(target_rows, Fp::Zero()));
    for (uint32_t c = 0; c < SHA256_NUM_COLUMNS; ++c)
        for (uint32_t r = 0; r < SHA256_ROWS_PER_BLOCK; ++r)
            trace_289[c][r] = t64[c][r];
    return true;
}

Fp Sha256EvalPrivateTransitionComposition(const Fp* cur_289, const Fp* nxt_8,
                                          Fp k_ctrl, Fp w_cur, Fp w_m2, Fp w_m7, Fp w_m15, Fp w_m16,
                                          Fp sel_active, Fp sel_sched, Fp sel_notlast, const Fp* tc)
{
    static const VParams p = MakeParams(ShaVariant::SHA256);
    Fp ctv[9] = {k_ctrl, w_cur, w_m2, w_m7, w_m15, w_m16, sel_notlast, sel_sched, sel_active};
    RowView v{&p, cur_289, nxt_8, ctv};
    CompositionVisitor comp{tc};
    EmitConstraints(v, comp);
    return comp.acc;
}

} // namespace QSAVE::seedproof::shaair
