// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE: private-witness HKDF-SHA512 derivation AIR composed with
// the commit_air Poseidon commitment, prover + verifier in the STK2 machinery. See
// hkdf_air.h for the AIR, the trace layout and the honest-scope note.
//
// RELATION TO THE STK2, sha_air, secp_air AND commit_air FILES: the Merkle-path / FRI-fold /
// DEEP / reader / parallel helpers below are deliberate LOCAL COPIES of
// sha_air.cpp's file-static helpers (themselves copies of secp_air's and of
// seed_stark's) — the lane discipline is that
// each proof format carries its own copies so no frozen file is modified. The
// SHA round/schedule arithmetic is sha_air's SHA-512 shape (HB=2 limbs, 8 banks,
// 128-row blocks) specialised to SHA-512 and re-bound from public message
// control columns onto the committed WIN shift register.

#include <test/util/qsave_hkdf_air.h>

#include <test/util/qsave_cseed.h>
#include <test/util/qsave_cseed_air.h>
#include <consensus/qsave/seedproof/statement.h>
#include <consensus/qsave/stark/merkle.h>
#include <consensus/qsave/stark/ntt.h>
#include <consensus/qsave/stark/transcript.h>

#include <crypto/hmac_sha512.h>

#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <functional>
#include <thread>
#include <vector>

namespace QSAVE::seedproof::hkdfair {

using stark::Fp;
using stark::FiatShamirChannel;
using stark::FriQueryLayer;
using stark::MerklePath;
using stark::MerkleTree;
using stark::PoseidonHash;
using stark::PoseidonMerkleHash;
using stark::QueryProof;

namespace {

constexpr char TRANSCRIPT_TAG[] = "QSAVE/v1/hkdf-air-a3a-transcript";
constexpr size_t HKDF_MAX_PROOF_BYTES = 1u << 24;

// Fixed SHA-512 shape (sha_air's VParams for SHA512, frozen).
constexpr uint32_t WB = 64;      // word bits
constexpr uint32_t HB = 2;       // 32-bit half-limbs per word
constexpr uint32_t ROUNDS = 80;  // compression rounds
constexpr uint32_t ROWS = 128;   // rows per block
constexpr uint32_t NBLOCKS = 8;  // extract(4) + expand(4) compressions
constexpr uint32_t N = HKDF_TRACE_LENGTH; // 1024 = NBLOCKS * ROWS
constexpr uint32_t PWIDTH = stark::POSEIDON_WIDTH;          // 12
constexpr uint32_t PTOTAL_ROUNDS = stark::POSEIDON_TOTAL_ROUNDS; // 30
constexpr uint32_t PHALF_FULL = stark::POSEIDON_HALF_FULL;       // 4

// Rotation/shift amounts (FIPS 180-4 SHA-512): Sigma0, Sigma1, sigma0, sigma1.
constexpr uint32_t BS0[3] = {28, 34, 39};
constexpr uint32_t BS1[3] = {14, 18, 41};
constexpr uint32_t SS0[3] = {1, 8, 7};
constexpr uint32_t SS1[3] = {19, 61, 6};

// ----- committed column map (sha_air's SHA-512 layout, then the composition) -----
constexpr uint32_t COL_IS = 0;           // 8 words x 2 limbs = 16
constexpr uint32_t COL_OS = 16;          // 16
constexpr uint32_t COL_BITS = 32;        // 8 banks x 64 bits = 512
constexpr uint32_t COL_T1 = 544;         // 2
constexpr uint32_t COL_T2 = 546;         // 2
constexpr uint32_t COL_CARRY = 548;      // 5 banks x 3 bits x 2 limbs = 30
// bit bank order: 0=a 1=b 2=c 3=e 4=f 5=g 6=wm2 7=wm15
// carry bank order: 0=cT1 1=cT2 2=cA 3=cE 4=cSig ; each limb has 3 bits
// --- composition columns (new here) ---
constexpr uint32_t COL_WIN = 578;        // 17 window entries x 2 limbs = 34
constexpr uint32_t COL_HBUS = 612;       // 8 words x 2 = 16 (block Hin bus)
constexpr uint32_t COL_HOUT = 628;       // 8 words x 2 = 16 (feed-forward bus)
constexpr uint32_t COL_FFC = 644;        // 8 words x 2 = 16 (FF carry bits)
constexpr uint32_t COL_MBUSA = 660;      // 8 words x 2 = 16 (message bus A)
constexpr uint32_t COL_MBUSB = 676;      // 8 words x 2 = 16 (message bus B)
constexpr uint32_t COL_LANE = 692;       // 8 injective 32-bit limbs (rate 0..7)
constexpr uint32_t COL_PSTATE = 700;     // 12 Poseidon lanes
constexpr uint32_t COL_PSBOX = 712;      // 12 (state+RC)^7 helper lanes
static_assert(COL_PSBOX + PWIDTH == HKDF_NUM_COLUMNS);

// ----- public control column map -----
constexpr uint32_t CT_K = 0;             // 2 (round constant limbs)
constexpr uint32_t CT_WPUB = 2;          // 2 (public message word limbs)
constexpr uint32_t CT_SELACTIVE = 4;
constexpr uint32_t CT_SELSCHED = 5;
constexpr uint32_t CT_SELNOTLAST = 6;
constexpr uint32_t CT_SELWPUB = 7;
constexpr uint32_t CT_SELW0 = 8;
constexpr uint32_t CT_SELROW0 = 9;
constexpr uint32_t CT_SELGAPZERO = 10;
constexpr uint32_t CT_SELNOTBLOCKLAST = 11;
constexpr uint32_t CT_SELFF = 12;
constexpr uint32_t CT_SELNOTFF = 13;
constexpr uint32_t CT_SELHOUTZERO = 14;
constexpr uint32_t CT_SELHOUTHOLD = 15;
constexpr uint32_t CT_SELHOUTSHIFT = 16;
constexpr uint32_t CT_SELDECOMP = 17;
constexpr uint32_t CT_SELLOADA0 = 18;
constexpr uint32_t CT_SELLOADA36 = 19;
constexpr uint32_t CT_SELLOADB5C = 20;
constexpr uint32_t CT_SELCONSA = 21;
constexpr uint32_t CT_SELCONSSHIFTA = 22;
constexpr uint32_t CT_SELHOLDA = 23;
constexpr uint32_t CT_SELCONSB = 24;
constexpr uint32_t CT_SELCONSSHIFTB = 25;
constexpr uint32_t CT_SELHOLDB = 26;
constexpr uint32_t CT_SELLANEINS = 27;
constexpr uint32_t CT_SELLANEHOLD = 28;
constexpr uint32_t CT_SELPOSEIN = 29;
constexpr uint32_t CT_SELPOSEROUND = 30;
constexpr uint32_t CT_SELSTATEZERO = 31;
constexpr uint32_t CT_SELCHAIN = 32;
constexpr uint32_t CT_SELCHAINRANGE = 33;
// Gap-cell zeroing selectors.
constexpr uint32_t CT_SELGAPBANK01 = 34; // gap rows EXCEPT row 80 (banks 0/1 host a'/e' only at row 80)
constexpr uint32_t CT_SELGAPBANK6 = 35;  // gap rows EXCEPT decomposition rows (bank 6 hosts the fronted word)
// Standard-Poseidon commitment schedule columns.
constexpr uint32_t CT_SELPOSEFULL = 36;  // 1 on the Poseidon full-round rows
constexpr uint32_t CT_PRC = 37;          // 12 Poseidon round-constant lanes
constexpr uint32_t NUM_CTRL = CT_PRC + PWIDTH; // 49

// Standard-Poseidon full/partial schedule helper + round constants (poseidon.h).
bool IsPoseFull(uint32_t r) { return r < PHALF_FULL || r >= PTOTAL_ROUNDS - PHALF_FULL; }
const std::array<Fp, stark::POSEIDON_TOTAL_ROUNDS * PWIDTH>& PoseidonRC()
{
    static const auto rc = stark::LoadRoundConstants();
    return rc;
}

// Global row landmarks (block 7's cross-section gap hosts the commitment). The
// 30-round sponge spans rows 980..1010 (input + 30 rounds), still inside the
// 48-row gap 976..1023, so the trace stays 1024 rows.
constexpr uint32_t ROW_POSE_IN = 7 * ROWS + 84;   // 980: Poseidon input row
constexpr uint32_t ROW_POSE_OUT = ROW_POSE_IN + PTOTAL_ROUNDS; // 1010: output row
constexpr uint32_t ROW_CHAIN_B4 = 4 * ROWS + 127; // 639: b4 -> b5 Hin chain
constexpr uint32_t ROW_CHAIN_B6 = 6 * ROWS + 127; // 895: b6 -> b7 Hin chain

constexpr uint64_t XPAD_I = 0x3636363636363636ULL; // HMAC ipad word
constexpr uint64_t XPAD_O = 0x5c5c5c5c5c5c5c5cULL; // HMAC opad word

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

// ============================================================================
// SHA-512 constants (FIPS 180-4)
// ============================================================================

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
// Powers of two as field elements (2^0 .. 2^63 for the byte-reversed lane
// recomposition; 2^32 for the limb additions).
// ============================================================================
struct PowTab {
    Fp p2[64];
    Fp two32;
    PowTab()
    {
        Fp f = Fp::One();
        for (int i = 0; i < 64; ++i) { p2[i] = f; f = f + f; }
        two32 = p2[32];
    }
};
const PowTab& Pows()
{
    static const PowTab t;
    return t;
}

const std::array<Fp, PWIDTH * PWIDTH>& MdsMatrix()
{
    static const std::array<Fp, PWIDTH * PWIDTH> mds = stark::LoadMDSMatrix();
    return mds;
}

// 32 bytes -> 4 Fp (8-byte LE each). Used to (de)serialize the OUTPUT Cx (four
// squeezed field elements). Matches commit_air / statement.cpp / commitment.rs.
std::array<Fp, 4> BytesToFp4(std::span<const unsigned char> s)
{
    std::array<Fp, 4> out{};
    for (int i = 0; i < 4; ++i) {
        uint64_t v = 0;
        for (int b = 7; b >= 0; --b) v = (v << 8) | s[i * 8 + b];
        out[i] = Fp(v);
    }
    return out;
}

// 32 bytes -> 8 Fp: INJECTIVE big-endian 32-bit limbs (the secret packing).
// limb[i] = S[4i]<<24 | S[4i+1]<<16 | S[4i+2]<<8 | S[4i+3], each < 2^32 < p.
// Matches commit_air / statement.cpp AuthorityCommitment / commitment.rs. Note
// limb[2k]=hi32 and limb[2k+1]=lo32 of Hout word k, so the in-trace source is
// (RecompHalf(bank6,1), RecompHalf(bank6,0)) with NO byte reversal.
std::array<Fp, 8> BytesToLimbs8(std::span<const unsigned char> s)
{
    std::array<Fp, 8> out{};
    for (int i = 0; i < 8; ++i) {
        const uint32_t v = (static_cast<uint32_t>(s[4 * i]) << 24) |
                           (static_cast<uint32_t>(s[4 * i + 1]) << 16) |
                           (static_cast<uint32_t>(s[4 * i + 2]) << 8) |
                           static_cast<uint32_t>(s[4 * i + 3]);
        out[i] = Fp(static_cast<uint64_t>(v));
    }
    return out;
}

// ============================================================================
// Out-of-circuit reference: SHA-512 schedule + compression (sha_air local copy,
// fixed to the 64-bit shape).
// ============================================================================

inline uint64_t Rotr64(uint64_t x, uint32_t n) { return (x >> n) | (x << (64 - n)); }

void ExpandSchedule(const uint64_t M[16], uint64_t W[80])
{
    for (uint32_t t = 0; t < 16; ++t) W[t] = M[t];
    for (uint32_t t = 16; t < ROUNDS; ++t) {
        const uint64_t x2 = W[t - 2], x15 = W[t - 15];
        const uint64_t s1 = Rotr64(x2, SS1[0]) ^ Rotr64(x2, SS1[1]) ^ (x2 >> SS1[2]);
        const uint64_t s0 = Rotr64(x15, SS0[0]) ^ Rotr64(x15, SS0[1]) ^ (x15 >> SS0[2]);
        W[t] = s1 + W[t - 7] + s0 + W[t - 16];
    }
}

void Compress(const uint64_t Hin[8], const uint64_t W[80], uint64_t Hout[8], uint64_t fs[8])
{
    uint64_t s[8];
    for (int i = 0; i < 8; ++i) s[i] = Hin[i];
    for (uint32_t t = 0; t < ROUNDS; ++t) {
        const uint64_t a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
        const uint64_t S1 = Rotr64(e, BS1[0]) ^ Rotr64(e, BS1[1]) ^ Rotr64(e, BS1[2]);
        const uint64_t ch = (e & f) ^ (~e & g);
        const uint64_t t1 = h + S1 + ch + K512[t] + W[t];
        const uint64_t S0 = Rotr64(a, BS0[0]) ^ Rotr64(a, BS0[1]) ^ Rotr64(a, BS0[2]);
        const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint64_t t2 = S0 + maj;
        s[7] = g; s[6] = f; s[5] = e; s[4] = d + t1;
        s[3] = c; s[2] = b; s[1] = a; s[0] = t1 + t2;
    }
    for (int i = 0; i < 8; ++i) { fs[i] = s[i]; Hout[i] = Hin[i] + s[i]; }
}

inline uint64_t ReadBE64(const unsigned char* p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}
inline void WriteBE64(unsigned char* p, uint64_t v)
{
    for (int i = 0; i < 8; ++i) p[i] = static_cast<unsigned char>((v >> (8 * (7 - i))) & 0xFF);
}
inline uint32_t LimbOf(uint64_t v, uint32_t l) { return static_cast<uint32_t>((v >> (32 * l)) & 0xFFFFFFFF); }

// ============================================================================
// The public plan — everything the VERIFIER can derive from the journal
// (seed_len, leaf_context): which message words are public and their values,
// the public Hin pins, the public fs pins of the two key blocks, and the
// mixed-word padding pins. Shared by prover and verifier so the control
// columns and boundary sets are byte-identical on both sides.
// ============================================================================

constexpr const char* ROOT_SALT = "QD4/v1/root";           // 11 bytes
constexpr const char* AUTHORITY_INFO = "QD4/v1/authority-secret"; // 23 bytes
constexpr uint32_t ROOT_SALT_LEN = 11;
constexpr uint32_t AUTHORITY_INFO_LEN = 23;

struct PublicPlan {
    uint32_t seed_len{0};
    std::vector<unsigned char> ctx;
    bool wpub[NBLOCKS][16]{};      //!< word is public
    uint64_t wval[NBLOCKS][16]{};  //!< its value when public
    bool has_hin_pin[NBLOCKS]{};   //!< IS(row 0) publicly pinned
    uint64_t hin_pin[NBLOCKS][8]{};
    bool has_fs_pin[NBLOCKS]{};    //!< OS(row 79) publicly pinned (b0, b2)
    uint64_t fs_pin[NBLOCKS][8]{};
    bool has_mixed{false};         //!< seed_len % 8 != 0
    uint32_t mixed_word{0};        //!< the seed/padding straddling word
    uint32_t mixed_rho{0};         //!< seed bytes inside it (1..7)
};

bool BuildPublicPlan(uint32_t seed_len, std::span<const unsigned char> ctx, PublicPlan& p)
{
    if (seed_len < HKDF_MIN_SEED_LEN || seed_len > HKDF_MAX_SEED_LEN) return false;
    if (ctx.size() > HKDF_MAX_CONTEXT_LEN) return false;
    p.seed_len = seed_len;
    p.ctx.assign(ctx.begin(), ctx.end());

    // b0 / b2: the HMAC-Extract key blocks — key = "QD4/v1/root", fully public.
    unsigned char k0[128] = {0};
    std::memcpy(k0, ROOT_SALT, ROOT_SALT_LEN);
    for (uint32_t w = 0; w < 16; ++w) {
        p.wpub[0][w] = true; p.wval[0][w] = ReadBE64(k0 + 8 * w) ^ XPAD_I;
        p.wpub[2][w] = true; p.wval[2][w] = ReadBE64(k0 + 8 * w) ^ XPAD_O;
    }
    p.has_hin_pin[0] = true;
    p.has_hin_pin[2] = true;
    for (int i = 0; i < 8; ++i) { p.hin_pin[0][i] = IV512[i]; p.hin_pin[2][i] = IV512[i]; }
    // Their compressions are publicly computable: pin fs (b0, b2) and the
    // chained Hin of b1, b3.
    {
        uint64_t W[80], Hout[8], fs[8];
        ExpandSchedule(p.wval[0], W);
        Compress(IV512, W, Hout, fs);
        p.has_fs_pin[0] = true;
        p.has_hin_pin[1] = true;
        for (int i = 0; i < 8; ++i) { p.fs_pin[0][i] = fs[i]; p.hin_pin[1][i] = Hout[i]; }
        ExpandSchedule(p.wval[2], W);
        Compress(IV512, W, Hout, fs);
        p.has_fs_pin[2] = true;
        p.has_hin_pin[3] = true;
        for (int i = 0; i < 8; ++i) { p.fs_pin[2][i] = fs[i]; p.hin_pin[3][i] = Hout[i]; }
    }

    // b1: seed || 0x80 || zeros || BE128 bit length. Seed words private.
    {
        const uint32_t m = seed_len / 8;
        const uint32_t rho = seed_len % 8;
        p.has_mixed = rho != 0;
        p.mixed_word = m;
        p.mixed_rho = rho;
        for (uint32_t w = 0; w < 16; ++w) {
            if (w < m || (w == m && rho != 0)) continue; // private (or mixed)
            p.wpub[1][w] = true;
            if (w == m) p.wval[1][w] = 0x80ULL << 56;    // rho == 0: aligned pad
            else if (w == 15) p.wval[1][w] = static_cast<uint64_t>(128 + seed_len) * 8;
            else p.wval[1][w] = 0;                        // zero padding / high len
        }
    }

    // b3 / b7: 64-byte digest (private, bus-fed) || 0x80 || zeros || len 1536.
    for (uint32_t b : {3u, 7u}) {
        for (uint32_t w = 8; w < 16; ++w) {
            p.wpub[b][w] = true;
            if (w == 8) p.wval[b][w] = 0x80ULL << 56;
            else if (w == 15) p.wval[b][w] = 1536;
            else p.wval[b][w] = 0;
        }
    }

    // b4 / b6: PRK ^ pad (private, bus-fed) || pad^64 (public).
    for (uint32_t w = 8; w < 16; ++w) {
        p.wpub[4][w] = true; p.wval[4][w] = XPAD_I;
        p.wpub[6][w] = true; p.wval[6][w] = XPAD_O;
    }
    p.has_hin_pin[4] = true;
    p.has_hin_pin[6] = true;
    for (int i = 0; i < 8; ++i) { p.hin_pin[4][i] = IV512[i]; p.hin_pin[6][i] = IV512[i]; }

    // b5: info || 0x01 || 0x80 || zeros || BE128 bit length — fully public.
    {
        unsigned char buf[128] = {0};
        std::memcpy(buf, AUTHORITY_INFO, AUTHORITY_INFO_LEN);
        std::memcpy(buf + AUTHORITY_INFO_LEN, p.ctx.data(), p.ctx.size());
        const uint32_t data_len = AUTHORITY_INFO_LEN + static_cast<uint32_t>(p.ctx.size()) + 1;
        buf[data_len - 1] = 0x01; // HKDF-Expand counter byte
        buf[data_len] = 0x80;
        const uint64_t bitlen = static_cast<uint64_t>(128 + data_len) * 8;
        WriteBE64(buf + 120, bitlen); // bytes 112..119 stay zero (high 64 bits)
        for (uint32_t w = 0; w < 16; ++w) { p.wpub[5][w] = true; p.wval[5][w] = ReadBE64(buf + 8 * w); }
    }
    return true;
}

// ============================================================================
// The witness plan — prover-only. Runs the full derivation natively (the same
// 8 compressions the trace proves), cross-checked against statement.cpp's
// CHMAC_SHA512-based DeriveAuthoritySecret / AuthorityCommitment ground truth.
// ============================================================================

struct BlockData {
    uint64_t Hin[8];
    uint64_t M[16];
    uint64_t W[80];
    uint64_t Hout[8];
    uint64_t fs[8];
};

struct WitnessPlan {
    BlockData blk[NBLOCKS];
    unsigned char authority_secret[32];
    unsigned char cx[32];
    ~WitnessPlan()
    {
        memory_cleanse(blk, sizeof(blk));
        memory_cleanse(authority_secret, sizeof(authority_secret));
    }
};

void RunBlock(BlockData& b)
{
    ExpandSchedule(b.M, b.W);
    Compress(b.Hin, b.W, b.Hout, b.fs);
}

bool BuildWitnessPlan(std::span<const unsigned char> seed, const PublicPlan& p, WitnessPlan& w)
{
    const uint32_t L = p.seed_len;
    if (seed.size() != L) return false;

    // b0: extract-inner key block (public).
    for (uint32_t j = 0; j < 16; ++j) w.blk[0].M[j] = p.wval[0][j];
    for (int i = 0; i < 8; ++i) w.blk[0].Hin[i] = IV512[i];
    RunBlock(w.blk[0]);

    // b1: seed block.
    {
        unsigned char buf[128] = {0};
        std::memcpy(buf, seed.data(), L);
        buf[L] = 0x80;
        WriteBE64(buf + 120, static_cast<uint64_t>(128 + L) * 8);
        for (uint32_t j = 0; j < 16; ++j) w.blk[1].M[j] = ReadBE64(buf + 8 * j);
        memory_cleanse(buf, sizeof(buf));
    }
    for (int i = 0; i < 8; ++i) w.blk[1].Hin[i] = w.blk[0].Hout[i];
    RunBlock(w.blk[1]);

    // b2: extract-outer key block (public).
    for (uint32_t j = 0; j < 16; ++j) w.blk[2].M[j] = p.wval[2][j];
    for (int i = 0; i < 8; ++i) w.blk[2].Hin[i] = IV512[i];
    RunBlock(w.blk[2]);

    // b3: inner digest block (words 0..7 = b1.Hout, the extract inner digest).
    for (uint32_t j = 0; j < 8; ++j) w.blk[3].M[j] = w.blk[1].Hout[j];
    for (uint32_t j = 8; j < 16; ++j) w.blk[3].M[j] = p.wval[3][j];
    for (int i = 0; i < 8; ++i) w.blk[3].Hin[i] = w.blk[2].Hout[i];
    RunBlock(w.blk[3]); // b3.Hout = PRK (qd4_root), 8 words

    // b4: expand-inner ipad block (words 0..7 = PRK ^ ipad).
    for (uint32_t j = 0; j < 8; ++j) w.blk[4].M[j] = w.blk[3].Hout[j] ^ XPAD_I;
    for (uint32_t j = 8; j < 16; ++j) w.blk[4].M[j] = p.wval[4][j];
    for (int i = 0; i < 8; ++i) w.blk[4].Hin[i] = IV512[i];
    RunBlock(w.blk[4]);

    // b5: info block (public words).
    for (uint32_t j = 0; j < 16; ++j) w.blk[5].M[j] = p.wval[5][j];
    for (int i = 0; i < 8; ++i) w.blk[5].Hin[i] = w.blk[4].Hout[i];
    RunBlock(w.blk[5]); // b5.Hout = expand inner digest

    // b6: expand-outer opad block (words 0..7 = PRK ^ opad).
    for (uint32_t j = 0; j < 8; ++j) w.blk[6].M[j] = w.blk[3].Hout[j] ^ XPAD_O;
    for (uint32_t j = 8; j < 16; ++j) w.blk[6].M[j] = p.wval[6][j];
    for (int i = 0; i < 8; ++i) w.blk[6].Hin[i] = IV512[i];
    RunBlock(w.blk[6]);

    // b7: expand-outer digest block (words 0..7 = b5.Hout).
    for (uint32_t j = 0; j < 8; ++j) w.blk[7].M[j] = w.blk[5].Hout[j];
    for (uint32_t j = 8; j < 16; ++j) w.blk[7].M[j] = p.wval[7][j];
    for (int i = 0; i < 8; ++i) w.blk[7].Hin[i] = w.blk[6].Hout[i];
    RunBlock(w.blk[7]); // b7.Hout words 0..3 = T(1)[0..31] = authority_secret

    for (int i = 0; i < 4; ++i) WriteBE64(w.authority_secret + 8 * i, w.blk[7].Hout[i]);

    // Fail-closed cross-checks against the plan and the independent native
    // derivation (statement.cpp -> CHMAC_SHA512 -> fixture-locked).
    for (uint32_t b = 0; b < NBLOCKS; ++b)
        for (uint32_t j = 0; j < 16; ++j)
            if (p.wpub[b][j] && w.blk[b].M[j] != p.wval[b][j]) return false;
    for (uint32_t b = 0; b < NBLOCKS; ++b) {
        if (p.has_hin_pin[b])
            for (int i = 0; i < 8; ++i) if (w.blk[b].Hin[i] != p.hin_pin[b][i]) return false;
        if (p.has_fs_pin[b])
            for (int i = 0; i < 8; ++i) if (w.blk[b].fs[i] != p.fs_pin[b][i]) return false;
    }
    {
        unsigned char native[32];
        DeriveAuthoritySecret(seed, p.ctx, native);
        const bool same = std::memcmp(native, w.authority_secret, 32) == 0;
        memory_cleanse(native, sizeof(native));
        if (!same) return false;
    }
    AuthorityCommitment(w.authority_secret, w.cx);
    return true;
}

// ============================================================================
// Row classification + public control columns. Shared: the prover LDEs these,
// the verifier recomputes them and evaluates at the OOD point.
// ============================================================================

inline bool IsDecompRow(uint32_t b, uint32_t t)
{
    if (b == 1 || b == 3 || b == 5) return t >= 80 && t <= 87;
    if (b == 7) return t >= 80 && t <= 83;
    return false;
}

using TraceCols = std::vector<std::vector<Fp>>;

void BuildControls(const PublicPlan& p, TraceCols& ctrl)
{
    ctrl.assign(NUM_CTRL, std::vector<Fp>(N, Fp::Zero()));
    for (uint32_t b = 0; b < NBLOCKS; ++b) {
        for (uint32_t t = 0; t < ROWS; ++t) {
            const uint32_t r = b * ROWS + t;
            const bool round = t < ROUNDS;
            if (round) {
                ctrl[CT_SELACTIVE][r] = Fp::One();
                if (t >= 16) ctrl[CT_SELSCHED][r] = Fp::One();
                if (t + 1 < ROUNDS) ctrl[CT_SELNOTLAST][r] = Fp::One();
                for (uint32_t l = 0; l < HB; ++l) ctrl[CT_K + l][r] = Fp(LimbOf(K512[t], l));
                if (t < 16 && p.wpub[b][t]) {
                    ctrl[CT_SELWPUB][r] = Fp::One();
                    for (uint32_t l = 0; l < HB; ++l) ctrl[CT_WPUB + l][r] = Fp(LimbOf(p.wval[b][t], l));
                }
            }
            if (b == 1 && t == 0) ctrl[CT_SELW0][r] = Fp::One();
            if (t == 0) ctrl[CT_SELROW0][r] = Fp::One();
            if (t >= 80) ctrl[CT_SELGAPZERO][r] = Fp::One();
            if (t <= 126) ctrl[CT_SELNOTBLOCKLAST][r] = Fp::One();
            if (t == 79) ctrl[CT_SELFF][r] = Fp::One();
            else ctrl[CT_SELNOTFF][r] = Fp::One();
            if (t <= 78) ctrl[CT_SELHOUTZERO][r] = Fp::One();
            const bool shift_hout = ((b == 1 || b == 3 || b == 5) && t >= 80 && t <= 86) ||
                                    (b == 7 && t >= 80 && t <= 82);
            if (shift_hout) ctrl[CT_SELHOUTSHIFT][r] = Fp::One();
            else if (t >= 79 && t <= 126) ctrl[CT_SELHOUTHOLD][r] = Fp::One();
            if (IsDecompRow(b, t)) ctrl[CT_SELDECOMP][r] = Fp::One();
            const bool loadA0 = (b == 1 || b == 5) && t >= 80 && t <= 87;
            const bool loadA36 = b == 3 && t >= 80 && t <= 87;
            const bool loadB5c = b == 3 && t >= 80 && t <= 87;
            const bool consShiftA = (b == 3 || b == 4 || b == 7) && t <= 6;
            const bool consShiftB = b == 6 && t <= 6;
            if (loadA0) ctrl[CT_SELLOADA0][r] = Fp::One();
            if (loadA36) ctrl[CT_SELLOADA36][r] = Fp::One();
            if (loadB5c) ctrl[CT_SELLOADB5C][r] = Fp::One();
            if ((b == 3 || b == 4 || b == 7) && t <= 7) ctrl[CT_SELCONSA][r] = Fp::One();
            if (consShiftA) ctrl[CT_SELCONSSHIFTA][r] = Fp::One();
            if (r <= N - 2 && !loadA0 && !loadA36 && !consShiftA) ctrl[CT_SELHOLDA][r] = Fp::One();
            if (b == 6 && t <= 7) ctrl[CT_SELCONSB][r] = Fp::One();
            if (consShiftB) ctrl[CT_SELCONSSHIFTB][r] = Fp::One();
            if (r <= N - 2 && !loadB5c && !consShiftB) ctrl[CT_SELHOLDB][r] = Fp::One();
            const bool laneIns = b == 7 && t >= 80 && t <= 83;
            if (laneIns) ctrl[CT_SELLANEINS][r] = Fp::One();
            if (r <= N - 2 && !laneIns) ctrl[CT_SELLANEHOLD][r] = Fp::One();
            if (r == ROW_POSE_IN) ctrl[CT_SELPOSEIN][r] = Fp::One();
            if (r >= ROW_POSE_IN && r < ROW_POSE_OUT) {
                // Rows 980..1009 host the 30 Poseidon rounds. selPoseFull marks the
                // full rounds; CT_PRC carries the round's 12 round constants.
                ctrl[CT_SELPOSEROUND][r] = Fp::One();
                const uint32_t pr = r - ROW_POSE_IN; // round index 0..29
                if (IsPoseFull(pr)) ctrl[CT_SELPOSEFULL][r] = Fp::One();
                const auto& prc = PoseidonRC();
                for (uint32_t i = 0; i < PWIDTH; ++i) ctrl[CT_PRC + i][r] = prc[pr * PWIDTH + i];
            }
            if (r < ROW_POSE_IN || r > ROW_POSE_OUT) ctrl[CT_SELSTATEZERO][r] = Fp::One();
            if (r == ROW_CHAIN_B4 || r == ROW_CHAIN_B6) ctrl[CT_SELCHAIN][r] = Fp::One();
            if (r == ROW_CHAIN_B4 + 1 || r == ROW_CHAIN_B6 + 1) ctrl[CT_SELCHAINRANGE][r] = Fp::One();
            // Mark the inert cross-section gap cells for zeroing. Banks
            // 0/1 host the last round's a'/e' only at row 80; bank 6 hosts the
            // fronted HOUT word only on decomposition rows — exclude those.
            if (t >= 81) ctrl[CT_SELGAPBANK01][r] = Fp::One();
            if (t >= 80 && !IsDecompRow(b, t)) ctrl[CT_SELGAPBANK6][r] = Fp::One();
        }
    }
}

// ============================================================================
// Boundary set (public), in a FIXED order shared by prover and verifier.
// ============================================================================

struct BoundaryPoint {
    uint32_t row;
    uint32_t col;
    Fp expected;
    Fp coeff;
};

uint32_t NumBoundary(const PublicPlan& p)
{
    // 6 Hin pins x 16 + 2 fs pins x 16 + mixed bit pins + 4 input-cap lanes
    // (state[8..10]=0, state[11]=8) + 4 Cx lanes + 40 row-0 bus zeros
    // (MBUSA 16, MBUSB 16, LANE 8).
    uint32_t n = 6 * 16 + 2 * 16 + 4 + 4 + 40;
    if (p.has_mixed) n += 64 - 8 * p.mixed_rho;
    return n;
}

std::vector<BoundaryPoint> BuildBoundary(const PublicPlan& p, std::span<const unsigned char> cx,
                                         const std::vector<Fp>& bc)
{
    std::vector<BoundaryPoint> out;
    out.reserve(bc.size());
    size_t k = 0;
    // 1. Public Hin pins: IS(row 0) of b0,b1,b2,b3,b4,b6.
    for (uint32_t b = 0; b < NBLOCKS; ++b) {
        if (!p.has_hin_pin[b]) continue;
        for (uint32_t w = 0; w < 8; ++w)
            for (uint32_t l = 0; l < HB; ++l)
                out.push_back({b * ROWS, COL_IS + w * HB + l, Fp(LimbOf(p.hin_pin[b][w], l)), bc[k++]});
    }
    // 2. Public fs pins: OS(row 79) of b0, b2 (their whole compression is public).
    for (uint32_t b = 0; b < NBLOCKS; ++b) {
        if (!p.has_fs_pin[b]) continue;
        for (uint32_t w = 0; w < 8; ++w)
            for (uint32_t l = 0; l < HB; ++l)
                out.push_back({b * ROWS + (ROUNDS - 1), COL_OS + w * HB + l, Fp(LimbOf(p.fs_pin[b][w], l)), bc[k++]});
    }
    // 3. Mixed-word padding pins: the wm15 bit bank decomposes W[m] at row
    //    m+15 of b1; pin the 0x80 byte and the trailing zero bytes, leaving
    //    exactly the seed bytes free. Bit 63-8*rho is the 0x80 bit.
    if (p.has_mixed) {
        const uint32_t row = ROWS + p.mixed_word + 15;
        const uint32_t top = 63 - 8 * p.mixed_rho;
        for (uint32_t i = 0; i <= top; ++i)
            out.push_back({row, COL_BITS + 7 * WB + i, i == top ? Fp::One() : Fp::Zero(), bc[k++]});
    }
    // 4. Poseidon input capacity at the input row: state[8..10]=0 and state[11]=8
    //    (length-domain-separation). Rate lanes 0..7 are fed from the lane bus.
    for (uint32_t w = 8; w < 11; ++w)
        out.push_back({ROW_POSE_IN, COL_PSTATE + w, Fp::Zero(), bc[k++]});
    out.push_back({ROW_POSE_IN, COL_PSTATE + 11, Fp(static_cast<uint64_t>(8)), bc[k++]});
    // 5. The public Cx: lanes 0..3 at the output row.
    {
        const std::array<Fp, 4> cx4 = BytesToFp4(cx);
        for (uint32_t w = 0; w < 4; ++w)
            out.push_back({ROW_POSE_OUT, COL_PSTATE + w, cx4[w], bc[k++]});
    }
    // 6. Row-0 bus zeros (hold constraints then keep them pinned until loaded).
    for (uint32_t c = 0; c < 16; ++c) out.push_back({0, COL_MBUSA + c, Fp::Zero(), bc[k++]});
    for (uint32_t c = 0; c < 16; ++c) out.push_back({0, COL_MBUSB + c, Fp::Zero(), bc[k++]});
    for (uint32_t c = 0; c < 8; ++c) out.push_back({0, COL_LANE + c, Fp::Zero(), bc[k++]});
    return out;
}

void AbsorbPublicPreamble(FiatShamirChannel& channel, std::span<const unsigned char> binding32,
                          uint32_t seed_len, std::span<const unsigned char> ctx,
                          const std::vector<unsigned char>& cx)
{
    channel.Absorb(reinterpret_cast<const unsigned char*>(TRANSCRIPT_TAG), sizeof(TRANSCRIPT_TAG) - 1);
    channel.Absorb(binding32.data(), binding32.size());
    unsigned char len_buf[4] = {static_cast<unsigned char>(N & 0xFF),
                                static_cast<unsigned char>((N >> 8) & 0xFF),
                                static_cast<unsigned char>((N >> 16) & 0xFF),
                                static_cast<unsigned char>((N >> 24) & 0xFF)};
    channel.Absorb(len_buf, 4);
    unsigned char sl[2] = {static_cast<unsigned char>(seed_len & 0xFF),
                           static_cast<unsigned char>((seed_len >> 8) & 0xFF)};
    channel.Absorb(sl, 2);
    unsigned char cl[2] = {static_cast<unsigned char>(ctx.size() & 0xFF),
                           static_cast<unsigned char>((ctx.size() >> 8) & 0xFF)};
    channel.Absorb(cl, 2);
    if (!ctx.empty()) channel.Absorb(ctx.data(), ctx.size());
    channel.Absorb(cx.data(), cx.size());
}

// ============================================================================
// The constraint visitor — shared by the composition (prover LDE + verifier
// OOD) and the prover's native self-check. Emits (selector, residual) pairs in
// a FIXED order matching the coefficient squeeze. NOTE: unlike sha_air the next-row
// view spans ALL columns (buses and the a'/e' gap-row decomposition need it).
// ============================================================================

struct RowView {
    const Fp* cur;  //!< all HKDF_NUM_COLUMNS committed columns at this row
    const Fp* nxt;  //!< all committed columns at the next row
    const Fp* ctrl; //!< NUM_CTRL control values at this row (verifier: at z)

    Fp Cur(uint32_t c) const { return cur[c]; }
    Fp Nxt(uint32_t c) const { return nxt[c]; }
    Fp Ctrl(uint32_t c) const { return ctrl[c]; }
    Fp Bit(uint32_t bank, uint32_t i) const { return cur[COL_BITS + bank * WB + i]; }
    Fp NxtBit(uint32_t bank, uint32_t i) const { return nxt[COL_BITS + bank * WB + i]; }
    //! round-carry value: bank m, limb l (3 bits).
    Fp Carry(uint32_t bank, uint32_t l) const
    {
        const uint32_t base = COL_CARRY + bank * (3 * HB) + l * 3;
        const PowTab& pw = Pows();
        return cur[base] + pw.p2[1] * cur[base + 1] + pw.p2[2] * cur[base + 2];
    }
    Fp Win(uint32_t j, uint32_t l) const { return cur[COL_WIN + j * HB + l]; }
    Fp NxtWin(uint32_t j, uint32_t l) const { return nxt[COL_WIN + j * HB + l]; }
    Fp HBus(uint32_t w, uint32_t l) const { return cur[COL_HBUS + w * HB + l]; }
    Fp NxtHBus(uint32_t w, uint32_t l) const { return nxt[COL_HBUS + w * HB + l]; }
    Fp Hout(uint32_t w, uint32_t l) const { return cur[COL_HOUT + w * HB + l]; }
    Fp NxtHout(uint32_t w, uint32_t l) const { return nxt[COL_HOUT + w * HB + l]; }
    Fp Ffc(uint32_t w, uint32_t l) const { return cur[COL_FFC + w * HB + l]; }
    Fp MBusA(uint32_t w, uint32_t l) const { return cur[COL_MBUSA + w * HB + l]; }
    Fp NxtMBusA(uint32_t w, uint32_t l) const { return nxt[COL_MBUSA + w * HB + l]; }
    Fp MBusB(uint32_t w, uint32_t l) const { return cur[COL_MBUSB + w * HB + l]; }
    Fp NxtMBusB(uint32_t w, uint32_t l) const { return nxt[COL_MBUSB + w * HB + l]; }
    Fp Lane(uint32_t j) const { return cur[COL_LANE + j]; }
    Fp NxtLane(uint32_t j) const { return nxt[COL_LANE + j]; }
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
    const PowTab& pw = Pows();
    Fp acc = Fp::Zero();
    for (uint32_t j = 0; j < 32; ++j) {
        const uint32_t i = limb * 32 + j;
        const Fp ob = Xor3(v.Bit(bank, (i + rot[0]) % WB),
                           v.Bit(bank, (i + rot[1]) % WB),
                           v.Bit(bank, (i + rot[2]) % WB));
        acc = acc + pw.p2[j] * ob;
    }
    return acc;
}

//! Value of a small-sigma (two rotr + one shr) `limb`-th half.
Fp SmallSigmaHalf(const RowView& v, uint32_t bank, const uint32_t rs[3], uint32_t limb)
{
    const PowTab& pw = Pows();
    Fp acc = Fp::Zero();
    for (uint32_t j = 0; j < 32; ++j) {
        const uint32_t i = limb * 32 + j;
        const Fp r0 = v.Bit(bank, (i + rs[0]) % WB);
        const Fp r1 = v.Bit(bank, (i + rs[1]) % WB);
        const Fp sh = (i + rs[2] < WB) ? v.Bit(bank, i + rs[2]) : Fp::Zero();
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

//! Recompose bit-bank `bank`'s `limb`-th half into a word value (current row).
Fp RecompHalf(const RowView& v, uint32_t bank, uint32_t limb)
{
    const PowTab& pw = Pows();
    Fp acc = Fp::Zero();
    for (uint32_t j = 0; j < 32; ++j) acc = acc + pw.p2[j] * v.Bit(bank, limb * 32 + j);
    return acc;
}

//! Same over the NEXT row's bank cells (the a'/e' gap-row range binding).
Fp NxtRecompHalf(const RowView& v, uint32_t bank, uint32_t limb)
{
    const PowTab& pw = Pows();
    Fp acc = Fp::Zero();
    for (uint32_t j = 0; j < 32; ++j) acc = acc + pw.p2[j] * v.NxtBit(bank, limb * 32 + j);
    return acc;
}

//! Recompose bank ^ (repeated constant byte) — linear in the bits: a set
//! constant bit contributes (1 - b), a clear one contributes b.
Fp XorRecompHalf(const RowView& v, uint32_t bank, uint32_t limb, uint8_t cbyte)
{
    const PowTab& pw = Pows();
    Fp acc = Fp::Zero();
    for (uint32_t j = 0; j < 32; ++j) {
        const uint32_t i = limb * 32 + j;
        const Fp b = v.Bit(bank, i);
        if ((cbyte >> (i & 7)) & 1) acc = acc + pw.p2[j] * (Fp::One() - b);
        else acc = acc + pw.p2[j] * b;
    }
    return acc;
}

//! Emit every transition/local constraint as (selector, residual) in fixed order.
template <typename Visitor>
void EmitConstraints(const RowView& v, Visitor&& emit)
{
    const PowTab& pw = Pows();
    const Fp one = Fp::One();
    const Fp two32 = pw.two32;
    const auto& mds = MdsMatrix();
    const Fp selActive = v.Ctrl(CT_SELACTIVE);
    const Fp selSched = v.Ctrl(CT_SELSCHED);
    const Fp selNotLast = v.Ctrl(CT_SELNOTLAST);
    const Fp selWpub = v.Ctrl(CT_SELWPUB);
    const Fp selW0 = v.Ctrl(CT_SELW0);
    const Fp selRow0 = v.Ctrl(CT_SELROW0);
    const Fp selGapZero = v.Ctrl(CT_SELGAPZERO);
    const Fp selNotBlockLast = v.Ctrl(CT_SELNOTBLOCKLAST);
    const Fp selFF = v.Ctrl(CT_SELFF);
    const Fp selNotFF = v.Ctrl(CT_SELNOTFF);
    const Fp selHoutZero = v.Ctrl(CT_SELHOUTZERO);
    const Fp selHoutHold = v.Ctrl(CT_SELHOUTHOLD);
    const Fp selHoutShift = v.Ctrl(CT_SELHOUTSHIFT);
    const Fp selDecomp = v.Ctrl(CT_SELDECOMP);
    const Fp selLoadA0 = v.Ctrl(CT_SELLOADA0);
    const Fp selLoadA36 = v.Ctrl(CT_SELLOADA36);
    const Fp selLoadB5c = v.Ctrl(CT_SELLOADB5C);
    const Fp selConsA = v.Ctrl(CT_SELCONSA);
    const Fp selConsShiftA = v.Ctrl(CT_SELCONSSHIFTA);
    const Fp selHoldA = v.Ctrl(CT_SELHOLDA);
    const Fp selConsB = v.Ctrl(CT_SELCONSB);
    const Fp selConsShiftB = v.Ctrl(CT_SELCONSSHIFTB);
    const Fp selHoldB = v.Ctrl(CT_SELHOLDB);
    const Fp selLaneIns = v.Ctrl(CT_SELLANEINS);
    const Fp selLaneHold = v.Ctrl(CT_SELLANEHOLD);
    const Fp selPoseIn = v.Ctrl(CT_SELPOSEIN);
    const Fp selPoseRound = v.Ctrl(CT_SELPOSEROUND);
    const Fp selPoseFull = v.Ctrl(CT_SELPOSEFULL);
    const Fp selStateZero = v.Ctrl(CT_SELSTATEZERO);
    const Fp selChain = v.Ctrl(CT_SELCHAIN);
    const Fp selChainRange = v.Ctrl(CT_SELCHAINRANGE);
    const Fp selGapBank01 = v.Ctrl(CT_SELGAPBANK01);
    const Fp selGapBank6 = v.Ctrl(CT_SELGAPBANK6);

    // ---- Group A: sha_air's SHA-512 round core, re-bound onto WIN ----
    // A1. booleanity of word bits (8 banks x 64), sel = 1.
    for (uint32_t bank = 0; bank < 8; ++bank) {
        for (uint32_t i = 0; i < WB; ++i) {
            const Fp x = v.Bit(bank, i);
            emit(one, x * (x - one));
        }
    }
    // A2. booleanity of round-carry bits (5 banks x 3 x HB), sel = 1.
    for (uint32_t bank = 0; bank < 5; ++bank)
        for (uint32_t l = 0; l < HB; ++l)
            for (uint32_t j = 0; j < 3; ++j) {
                const Fp x = v.Cur(COL_CARRY + bank * (3 * HB) + l * 3 + j);
                emit(one, x * (x - one));
            }
    // A3. booleanity of the feed-forward carry bits (8 words x 2), sel = 1.
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l) {
            const Fp x = v.Ffc(w, l);
            emit(one, x * (x - one));
        }
    // A4. recomposition of state words a,b,c,e,f,g (banks 0..5 -> IS 0,1,2,4,5,6).
    {
        const uint32_t wordOfBank[6] = {0, 1, 2, 4, 5, 6};
        for (uint32_t bk = 0; bk < 6; ++bk)
            for (uint32_t l = 0; l < HB; ++l)
                emit(selActive, v.Cur(COL_IS + wordOfBank[bk] * HB + l) - RecompHalf(v, bk, l));
    }
    // A5. schedule bank wm2 (bank 6) recomposes to the COMMITTED window W[t-2].
    for (uint32_t l = 0; l < HB; ++l) emit(selSched, v.Win(2, l) - RecompHalf(v, 6, l));
    // A6. schedule bank wm15 (bank 7) recomposes to W[t-15].
    for (uint32_t l = 0; l < HB; ++l) emit(selSched, v.Win(15, l) - RecompHalf(v, 7, l));
    // A7. C_T1 per limb (T1 = h + Sigma1(e) + Ch + K + W[t]), W[t] := WIN[0].
    {
        Fp carry_in = Fp::Zero();
        for (uint32_t l = 0; l < HB; ++l) {
            const Fp sig1 = SigmaHalf(v, 3, BS1, l);
            const Fp ch = ChHalf(v, l);
            const Fp sum = v.Cur(COL_IS + 7 * HB + l) + sig1 + ch + v.Ctrl(CT_K + l) +
                           v.Win(0, l) + carry_in;
            const Fp cout = v.Carry(0, l);
            emit(selActive, sum - v.Cur(COL_T1 + l) - two32 * cout);
            carry_in = cout;
        }
    }
    // A8. C_T2 per limb (T2 = Sigma0(a) + Maj).
    {
        Fp carry_in = Fp::Zero();
        for (uint32_t l = 0; l < HB; ++l) {
            const Fp sum = SigmaHalf(v, 0, BS0, l) + MajHalf(v, l) + carry_in;
            const Fp cout = v.Carry(1, l);
            emit(selActive, sum - v.Cur(COL_T2 + l) - two32 * cout);
            carry_in = cout;
        }
    }
    // A9. C_newA per limb (a' = T1 + T2).
    {
        Fp carry_in = Fp::Zero();
        for (uint32_t l = 0; l < HB; ++l) {
            const Fp sum = v.Cur(COL_T1 + l) + v.Cur(COL_T2 + l) + carry_in;
            const Fp cout = v.Carry(2, l);
            emit(selActive, sum - v.Cur(COL_OS + 0 * HB + l) - two32 * cout);
            carry_in = cout;
        }
    }
    // A10. C_newE per limb (e' = d + T1).
    {
        Fp carry_in = Fp::Zero();
        for (uint32_t l = 0; l < HB; ++l) {
            const Fp sum = v.Cur(COL_IS + 3 * HB + l) + v.Cur(COL_T1 + l) + carry_in;
            const Fp cout = v.Carry(3, l);
            emit(selActive, sum - v.Cur(COL_OS + 4 * HB + l) - two32 * cout);
            carry_in = cout;
        }
    }
    // A11. state shift copies OS = IS (b<-a, c<-b, d<-c, f<-e, g<-f, h<-g).
    {
        const uint32_t dst[6] = {1, 2, 3, 5, 6, 7};
        const uint32_t src[6] = {0, 1, 2, 4, 5, 6};
        for (uint32_t k = 0; k < 6; ++k)
            for (uint32_t l = 0; l < HB; ++l)
                emit(selActive, v.Cur(COL_OS + dst[k] * HB + l) - v.Cur(COL_IS + src[k] * HB + l));
    }
    // A12. sigma recurrence over the COMMITTED window:
    //      W[t] = sigma1(W[t-2]) + W[t-7] + sigma0(W[t-15]) + W[t-16].
    {
        Fp carry_in = Fp::Zero();
        for (uint32_t l = 0; l < HB; ++l) {
            const Fp s1 = SmallSigmaHalf(v, 6, SS1, l);
            const Fp s0 = SmallSigmaHalf(v, 7, SS0, l);
            const Fp sum = s1 + v.Win(7, l) + s0 + v.Win(16, l) + carry_in;
            const Fp cout = v.Carry(4, l);
            emit(selSched, sum - v.Win(0, l) - two32 * cout);
            carry_in = cout;
        }
    }
    // A13. transition: next.IS = cur.OS (round chaining within a block).
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selNotLast, v.Nxt(COL_IS + w * HB + l) - v.Cur(COL_OS + w * HB + l));

    // ---- Group B: the private sliding-window schedule ----
    // B1. window shift: next.WIN[j] = cur.WIN[j-1] for j = 1..16.
    for (uint32_t j = 1; j <= 16; ++j)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selNotLast, v.NxtWin(j, l) - v.Win(j - 1, l));
    // B2. public message words pin the window front.
    for (uint32_t l = 0; l < HB; ++l) emit(selWpub, v.Win(0, l) - v.Ctrl(CT_WPUB + l));
    // B3. the first seed word's range binding (bank 6 at b1 row 0 — W[0] is the
    //     only message word the schedule flow never decomposes).
    for (uint32_t l = 0; l < HB; ++l) emit(selW0, v.Win(0, l) - RecompHalf(v, 6, l));
    // B4. window tails start at zero each block.
    for (uint32_t j = 1; j <= 16; ++j)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selRow0, v.Win(j, l));
    // B5. window is dead (zero) on the cross-section gap rows.
    for (uint32_t j = 0; j <= 16; ++j)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selGapZero, v.Win(j, l));

    // ---- Group C: committed HIN/HOUT chaining ----
    // C1. HBUS loads the block's entering state at row 0.
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selRow0, v.HBus(w, l) - v.Cur(COL_IS + w * HB + l));
    // C2. HBUS holds across the whole block.
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selNotBlockLast, v.NxtHBus(w, l) - v.HBus(w, l));
    // C3. Davies-Meyer feed-forward at the last round: HOUT = HBUS + OS.
    for (uint32_t w = 0; w < 8; ++w) {
        emit(selFF, v.HBus(w, 0) + v.Cur(COL_OS + w * HB + 0) - v.Hout(w, 0) - two32 * v.Ffc(w, 0));
        emit(selFF, v.HBus(w, 1) + v.Cur(COL_OS + w * HB + 1) + v.Ffc(w, 0) - v.Hout(w, 1) - two32 * v.Ffc(w, 1));
    }
    // C4. last-round a'/e' range binding: banks 0/1 of the FOLLOWING gap row
    //     decompose OS[0]/OS[4] of the last round. Without this the final
    //     round's carry slack could smuggle a +-2^32 shift into the private
    //     feed-forward (sha_air closed this with its public OS boundary pins).
    for (uint32_t l = 0; l < HB; ++l) emit(selFF, NxtRecompHalf(v, 0, l) - v.Cur(COL_OS + 0 * HB + l));
    for (uint32_t l = 0; l < HB; ++l) emit(selFF, NxtRecompHalf(v, 1, l) - v.Cur(COL_OS + 4 * HB + l));
    // C5. feed-forward carries are zero away from the FF row.
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selNotFF, v.Ffc(w, l));
    // C6. HOUT is zero before the FF row.
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selHoutZero, v.Hout(w, l));
    // C7. HOUT holds where it is not shifting.
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selHoutHold, v.NxtHout(w, l) - v.Hout(w, l));
    // C8. HOUT word-shift past the decomposition bank (front consumption).
    for (uint32_t j = 0; j < 7; ++j)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selHoutShift, v.NxtHout(j, l) - v.Hout(j + 1, l));
    for (uint32_t l = 0; l < HB; ++l) emit(selHoutShift, v.NxtHout(7, l));
    // C9. private block chaining: next block's Hin = this block's HOUT
    //     (b4 -> b5 and b6 -> b7; the other Hins are public boundary pins).
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selChain, v.Nxt(COL_IS + w * HB + l) - v.Hout(w, l));
    // C10. chained-Hin d/h range binding: banks 6/7 at the chained block's row 0
    //      decompose IS[3]/IS[7] — the two words the row-0 bank flow does not
    //      cover — so a wrong FF carry cannot hand a non-canonical limb across
    //      the chain.
    for (uint32_t l = 0; l < HB; ++l) emit(selChainRange, RecompHalf(v, 6, l) - v.Cur(COL_IS + 3 * HB + l));
    for (uint32_t l = 0; l < HB; ++l) emit(selChainRange, RecompHalf(v, 7, l) - v.Cur(COL_IS + 7 * HB + l));

    // ---- Group D: gap-row decomposition + the message buses ----
    // D1. the fronted HOUT word is bit-decomposed in bank 6 (forces canonicity
    //     of every privately-consumed digest/PRK word).
    for (uint32_t l = 0; l < HB; ++l) emit(selDecomp, RecompHalf(v, 6, l) - v.Hout(0, l));
    // D2. MBUSA load (identity): shift down, tail-insert the decomposed word.
    for (uint32_t j = 0; j < 7; ++j)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selLoadA0, v.NxtMBusA(j, l) - v.MBusA(j + 1, l));
    for (uint32_t l = 0; l < HB; ++l) emit(selLoadA0, v.NxtMBusA(7, l) - RecompHalf(v, 6, l));
    // D3. MBUSA load (^ 0x36 — the HMAC ipad re-key).
    for (uint32_t j = 0; j < 7; ++j)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selLoadA36, v.NxtMBusA(j, l) - v.MBusA(j + 1, l));
    for (uint32_t l = 0; l < HB; ++l) emit(selLoadA36, v.NxtMBusA(7, l) - XorRecompHalf(v, 6, l, 0x36));
    // D4. MBUSB load (^ 0x5c — the HMAC opad re-key).
    for (uint32_t j = 0; j < 7; ++j)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selLoadB5c, v.NxtMBusB(j, l) - v.MBusB(j + 1, l));
    for (uint32_t l = 0; l < HB; ++l) emit(selLoadB5c, v.NxtMBusB(7, l) - XorRecompHalf(v, 6, l, 0x5c));
    // D5. MBUSA consumption: the destination block's word load.
    for (uint32_t l = 0; l < HB; ++l) emit(selConsA, v.Win(0, l) - v.MBusA(0, l));
    // D6. MBUSA consume-shift (advance the front, zero the tail).
    for (uint32_t j = 0; j < 7; ++j)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selConsShiftA, v.NxtMBusA(j, l) - v.MBusA(j + 1, l));
    for (uint32_t l = 0; l < HB; ++l) emit(selConsShiftA, v.NxtMBusA(7, l));
    // D7. MBUSA hold everywhere else (row 0 is boundary-pinned to zero).
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selHoldA, v.NxtMBusA(w, l) - v.MBusA(w, l));
    // D8..D10. MBUSB consumption / consume-shift / hold.
    for (uint32_t l = 0; l < HB; ++l) emit(selConsB, v.Win(0, l) - v.MBusB(0, l));
    for (uint32_t j = 0; j < 7; ++j)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selConsShiftB, v.NxtMBusB(j, l) - v.MBusB(j + 1, l));
    for (uint32_t l = 0; l < HB; ++l) emit(selConsShiftB, v.NxtMBusB(7, l));
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selHoldB, v.NxtMBusB(w, l) - v.MBusB(w, l));

    // ---- Group E: the 8 injective limb lanes + the Poseidon commitment ----
    // E1. lane insert: shift the 8-lane bus by two, then tail-insert the (hi32,
    //     lo32) halves of the decomposed authority_secret word — the injective
    //     8x32-bit packing. hi = RecompHalf(bank6,1), lo = RecompHalf(bank6,0);
    //     no byte reversal. After the four inserts the bus holds
    //     [hi0,lo0,hi1,lo1,hi2,lo2,hi3,lo3] = limb[0..7] at the input row.
    for (uint32_t j = 0; j < 6; ++j) emit(selLaneIns, v.NxtLane(j) - v.Lane(j + 2));
    emit(selLaneIns, v.NxtLane(6) - RecompHalf(v, 6, 1));
    emit(selLaneIns, v.NxtLane(7) - RecompHalf(v, 6, 0));
    // E2. lane hold (row 0 is boundary-pinned to zero).
    for (uint32_t j = 0; j < 8; ++j) emit(selLaneHold, v.NxtLane(j) - v.Lane(j));
    // E3. Poseidon input: rate lanes 0..7 = the 8 limb lanes (state[8..11] pinned
    //     by boundary: 8..10 = 0, 11 = 8 length-domain-sep).
    for (uint32_t w = 0; w < 8; ++w) emit(selPoseIn, v.Cur(COL_PSTATE + w) - v.Lane(w));
    // E4. S-box helper: sbox[i] = (state[i] + PRC_r[i])^7 (every row; zero rows
    //     have state = PRC = 0 so sbox = 0).
    for (uint32_t i = 0; i < PWIDTH; ++i)
        emit(one, v.Cur(COL_PSBOX + i) - (v.Cur(COL_PSTATE + i) + v.Ctrl(CT_PRC + i)).PowSeven());
    // E5. Poseidon round: next.state[i] = sum_j MDS[i][j]*FED[j] (selPoseRound).
    //     FED[0]=PSBOX[0]; FED[j>=1]=selPoseFull*PSBOX[j]+(1-selPoseFull)*(PSTATE[j]+PRC[j]).
    for (uint32_t i = 0; i < PWIDTH; ++i) {
        Fp acc = Fp::Zero();
        for (uint32_t j = 0; j < PWIDTH; ++j) {
            Fp fed;
            if (j == 0) {
                fed = v.Cur(COL_PSBOX + 0);
            } else {
                const Fp arc = v.Cur(COL_PSTATE + j) + v.Ctrl(CT_PRC + j);
                fed = selPoseFull * v.Cur(COL_PSBOX + j) + (one - selPoseFull) * arc;
            }
            acc = acc + mds[i * PWIDTH + j] * fed;
        }
        emit(selPoseRound, v.Nxt(COL_PSTATE + i) - acc);
    }
    // E6. the Poseidon lanes are zero outside the commitment window.
    for (uint32_t i = 0; i < PWIDTH; ++i) emit(selStateZero, v.Cur(COL_PSTATE + i));

    // ---- Group F: gap-cell zeroing (no inert committed cell is free) ----
    // On the cross-section gap rows (t >= 80) the SHA round columns IS/OS/T1/T2
    // and the round-carry cells are consumed by nothing; the round flow that
    // defines them stops at t < 80 (selActive) and the feed-forward reads OS only
    // at row 79. Left free they gave every statement many committed traces (a new
    // trace commitment => a new Fiat-Shamir transcript that still verifies), i.e.
    // transcript malleability + attacker-chosen grinding entropy. Pin them to 0 so
    // the trace is fully constrained on every row and the honest trace (which
    // already zeroes them) is the UNIQUE valid one, up to the ZK blinding
    // (multiples of Z_H, which vanish here on-domain and change nothing).
    // F1. IS / OS / T1 / T2 / round-carry are inert on all gap rows.
    for (uint32_t c = 0; c < 16; ++c) emit(selGapZero, v.Cur(COL_IS + c));
    for (uint32_t c = 0; c < 16; ++c) emit(selGapZero, v.Cur(COL_OS + c));
    for (uint32_t l = 0; l < HB; ++l) emit(selGapZero, v.Cur(COL_T1 + l));
    for (uint32_t l = 0; l < HB; ++l) emit(selGapZero, v.Cur(COL_T2 + l));
    for (uint32_t c = 0; c < 5 * (3 * HB); ++c) emit(selGapZero, v.Cur(COL_CARRY + c));
    // F2. bit banks 2,3,4,5,7 (c/e/f/g and wm15) are inert on every gap row.
    for (uint32_t bank : {2u, 3u, 4u, 5u, 7u})
        for (uint32_t i = 0; i < WB; ++i) emit(selGapZero, v.Bit(bank, i));
    // F3. banks 0,1 host the last round's a'/e' only at row 80: zero elsewhere.
    for (uint32_t i = 0; i < WB; ++i) emit(selGapBank01, v.Bit(0, i));
    for (uint32_t i = 0; i < WB; ++i) emit(selGapBank01, v.Bit(1, i));
    // F4. bank 6 hosts the fronted HOUT word only on decomposition rows: zero
    //     on every other gap row.
    for (uint32_t i = 0; i < WB; ++i) emit(selGapBank6, v.Bit(6, i));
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

//! Emission counter (fixes the coefficient-squeeze length).
struct CountVisitor {
    uint32_t n{0};
    void operator()(Fp, Fp) { ++n; }
};

uint32_t NumTransitionConstraints()
{
    static const uint32_t count = [] {
        std::vector<Fp> zero_cur(HKDF_NUM_COLUMNS, Fp::Zero());
        std::vector<Fp> zero_nxt(HKDF_NUM_COLUMNS, Fp::Zero());
        std::vector<Fp> zero_ctrl(NUM_CTRL, Fp::Zero());
        RowView v{zero_cur.data(), zero_nxt.data(), zero_ctrl.data()};
        CountVisitor cv;
        EmitConstraints(v, cv);
        return cv.n;
    }();
    return count;
}

struct HkdfCoeffs {
    std::vector<Fp> tc;
    std::vector<Fp> bc;
};

void SqueezeHkdfCoeffs(FiatShamirChannel& channel, uint32_t num_boundary, HkdfCoeffs& c)
{
    c.tc.resize(NumTransitionConstraints());
    for (auto& v : c.tc) v = channel.SqueezeField();
    c.bc.resize(num_boundary);
    for (auto& v : c.bc) v = channel.SqueezeField();
}

// ============================================================================
// Local copies of the STK2/sha_air verifier + prover helpers (lane discipline:
// byte-equivalent copies, no frozen file modified).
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

bool VerifyFRILocal(const HkdfStarkProof& proof, const std::vector<Fp>& fri_alphas,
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
void WriteU16LE(std::vector<unsigned char>& out, uint16_t v)
{
    out.push_back(static_cast<unsigned char>(v & 0xFF));
    out.push_back(static_cast<unsigned char>((v >> 8) & 0xFF));
}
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

class HkdfProofReader {
    const unsigned char* m_data;
    size_t m_size;
    size_t m_pos{0};
public:
    explicit HkdfProofReader(std::span<const unsigned char> data) : m_data(data.data()), m_size(data.size()) {}
    bool HasBytes(size_t n) const { return n <= m_size - m_pos; }
    size_t Remaining() const { return m_size - m_pos; }
    bool ReadBytes(unsigned char* out, size_t n) { if (!HasBytes(n)) return false; std::memcpy(out, m_data + m_pos, n); m_pos += n; return true; }
    bool ReadU8(uint8_t& out) { if (!HasBytes(1)) return false; out = m_data[m_pos++]; return true; }
    bool ReadU16LE(uint16_t& out) { if (!HasBytes(2)) return false; out = static_cast<uint16_t>(m_data[m_pos] | (m_data[m_pos + 1] << 8)); m_pos += 2; return true; }
    bool ReadU32LE(uint32_t& out) { if (!HasBytes(4)) return false; out = 0; for (int i = 3; i >= 0; --i) out = (out << 8) | m_data[m_pos + (size_t)i]; m_pos += 4; return true; }
    bool ReadU64LE(uint64_t& out) { if (!HasBytes(8)) return false; out = 0; for (int i = 7; i >= 0; --i) out = (out << 8) | m_data[m_pos + (size_t)i]; m_pos += 8; return true; }
    bool ReadFp(Fp& out) { if (!HasBytes(8)) return false; unsigned char buf[8]; std::memcpy(buf, m_data + m_pos, 8); m_pos += 8; return Fp::Deserialize(buf, out); }
    bool ReadDigest(std::array<Fp, stark::POSEIDON_CAPACITY>& out) { for (int i = 0; i < stark::POSEIDON_CAPACITY; ++i) if (!ReadFp(out[i])) return false; return true; }
    bool ReadMerklePathIn(MerklePath& path, uint32_t depth) { path.siblings.resize(depth); for (uint32_t i = 0; i < depth; ++i) if (!ReadDigest(path.siblings[i])) return false; return true; }
};

bool ValidateHkdfParams(const HkdfStarkProof& p)
{
    if (!IsPow2(p.trace_length) || p.trace_length != N) return false;
    if (p.num_columns != HKDF_NUM_COLUMNS) return false;
    if (p.blowup_factor != HKDF_BLOWUP_FACTOR) return false;
    if (p.num_queries != HKDF_NUM_QUERIES) return false;
    if (p.fri_layers == 0 || p.fri_layers != CanonicalFriLayers(p.trace_length)) return false;
    if (p.seed_len < HKDF_MIN_SEED_LEN || p.seed_len > HKDF_MAX_SEED_LEN) return false;
    if (p.ctx_len > HKDF_MAX_CONTEXT_LEN) return false;
    if (p.cx.size() != 32) return false;
    // Canonical Cx. The journal Cx must be the EXACT 4-limb canonical
    // Goldilocks encoding the native AuthorityCommitment emits (each 8-byte LE
    // limb strictly < p). Fp reduces values >= p, so the boundary set built from
    // BytesToFp4(cx) would otherwise accept a non-canonical limb x+p as an alias
    // of x — letting a prover journal a distinct-but-equivalent Cx. Fp::Deserialize
    // is exactly this canonical decoder (rejects any 8-byte limb >= MODULUS).
    for (int i = 0; i < 4; ++i) {
        Fp limb;
        if (!Fp::Deserialize(p.cx.data() + i * 8, limb)) return false;
    }
    return true;
}

} // namespace

// ============================================================================
// Exact length + deserialization
// ============================================================================

uint64_t HkdfProofExactLength(size_t ctx_len)
{
    if (ctx_len > HKDF_MAX_CONTEXT_LEN) return 0;
    const uint32_t fri_layers = CanonicalFriLayers(N);
    const uint64_t lde = static_cast<uint64_t>(N) * HKDF_BLOWUP_FACTOR;
    const uint32_t depth = Log2Exact(lde);
    uint32_t final_domain = 0;
    if (!stark::FinalFriDomainSize(static_cast<uint32_t>(lde), fri_layers, final_domain)) return 0;
    uint32_t final_len = 0;
    if (!stark::FinalFriPolynomialLength(final_domain, HKDF_BLOWUP_FACTOR, final_len)) return 0;

    const uint64_t header = 4 + 1 + 4 * 5 + 8;      // magic+ver + 5 u32 + nonce
    const uint64_t publics = 2 + 2 + 32;  // seed_len, ctx_len, cx (no ctx bytes)
    const uint64_t commitments = 2 * 32;
    const uint64_t ood = (2ULL * HKDF_NUM_COLUMNS + 1) * 8;
    const uint64_t fri_commits = static_cast<uint64_t>(fri_layers) * 32;
    const uint64_t fri_final = static_cast<uint64_t>(final_len) * 8;
    uint64_t per_query = static_cast<uint64_t>(HKDF_NUM_COLUMNS) * 8 + static_cast<uint64_t>(depth) * 32;
    per_query += 8 + static_cast<uint64_t>(depth) * 32;
    for (uint32_t l = 0; l < fri_layers; ++l) per_query += 2 * 8 + static_cast<uint64_t>(depth - 1 - l) * 32;
    return header + publics + commitments + ood + fri_commits + fri_final +
           static_cast<uint64_t>(HKDF_NUM_QUERIES) * per_query;
}

bool DeserializeHkdfProof(std::span<const unsigned char> data, HkdfStarkProof& proof)
{
    if (data.size() > HKDF_MAX_PROOF_BYTES) return false;
    if (data.size() < 69) return false;
    HkdfProofReader reader(data);
    unsigned char magic[4];
    if (!reader.ReadBytes(magic, 4)) return false;
    if (std::memcmp(magic, HKDF_PROOF_MAGIC, 4) != 0) return false;
    uint8_t version = 0;
    if (!reader.ReadU8(version) || version != HKDF_PROOF_VERSION) return false;
    if (!reader.ReadU32LE(proof.trace_length)) return false;
    if (!reader.ReadU32LE(proof.num_columns)) return false;
    if (!reader.ReadU32LE(proof.blowup_factor)) return false;
    if (!reader.ReadU32LE(proof.num_queries)) return false;
    if (!reader.ReadU32LE(proof.fri_layers)) return false;
    if (!reader.ReadU64LE(proof.grinding_nonce)) return false;

    if (!reader.ReadU16LE(proof.seed_len)) return false;
    if (!reader.ReadU16LE(proof.ctx_len)) return false;              // length only
    if (proof.ctx_len > HKDF_MAX_CONTEXT_LEN) return false;
    proof.cx.assign(32, 0);
    if (!reader.ReadBytes(proof.cx.data(), 32)) return false;        // no ctx bytes on wire

    if (!ValidateHkdfParams(proof)) return false;
    if (data.size() != HkdfProofExactLength(proof.ctx_len)) return false;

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
    for (uint32_t q = 0; q < proof.num_queries; ++q) {
        QueryProof& qp = proof.queries[q];
        qp.trace_values.resize(proof.num_columns);
        for (uint32_t c = 0; c < proof.num_columns; ++c) if (!reader.ReadFp(qp.trace_values[c])) return false;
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
// Trace building (prover-side)
// ============================================================================

namespace {

//! Build the committed trace (720 x 1024) for a witness plan. Returns false on
//! any internal inconsistency (fail-closed). The caller cleanses `trace`.
bool BuildTrace(const WitnessPlan& wp, TraceCols& trace)
{
    trace.assign(HKDF_NUM_COLUMNS, std::vector<Fp>(N, Fp::Zero()));

    for (uint32_t b = 0; b < NBLOCKS; ++b) {
        const BlockData& blk = wp.blk[b];
        uint64_t s[8];
        for (int i = 0; i < 8; ++i) s[i] = blk.Hin[i];

        // ---- round rows 0..79 ----
        for (uint32_t t = 0; t < ROUNDS; ++t) {
            const uint32_t row = b * ROWS + t;
            const uint64_t a = s[0], bb = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];

            const uint64_t ISvals[8] = {a, bb, c, d, e, f, g, h};
            for (uint32_t w = 0; w < 8; ++w)
                for (uint32_t l = 0; l < HB; ++l)
                    trace[COL_IS + w * HB + l][row] = Fp(LimbOf(ISvals[w], l));

            // bit banks a,b,c,e,f,g
            const uint64_t bankWord[6] = {a, bb, c, e, f, g};
            for (uint32_t bk = 0; bk < 6; ++bk)
                for (uint32_t i = 0; i < WB; ++i)
                    trace[COL_BITS + bk * WB + i][row] = Fp((bankWord[bk] >> i) & 1);
            // schedule banks wm2/wm15 (t >= 16); row-0 range-binding overrides.
            uint64_t bank6v = 0, bank7v = 0;
            if (t >= 16) { bank6v = blk.W[t - 2]; bank7v = blk.W[t - 15]; }
            if (t == 0 && b == 1) bank6v = blk.W[0];                    // selW0
            if (t == 0 && (b == 5 || b == 7)) { bank6v = blk.Hin[3]; bank7v = blk.Hin[7]; } // selChainRange
            for (uint32_t i = 0; i < WB; ++i) {
                trace[COL_BITS + 6 * WB + i][row] = Fp((bank6v >> i) & 1);
                trace[COL_BITS + 7 * WB + i][row] = Fp((bank7v >> i) & 1);
            }

            // round arithmetic (per-limb, matching the constraints)
            const uint64_t S1 = Rotr64(e, BS1[0]) ^ Rotr64(e, BS1[1]) ^ Rotr64(e, BS1[2]);
            const uint64_t ch = (e & f) ^ (~e & g);
            const uint64_t K = K512[t];
            const uint64_t S0 = Rotr64(a, BS0[0]) ^ Rotr64(a, BS0[1]) ^ Rotr64(a, BS0[2]);
            const uint64_t maj = (a & bb) ^ (a & c) ^ (bb & c);

            auto lo = [](uint64_t x) { return x & 0xFFFFFFFFULL; };
            auto hi = [](uint64_t x) { return (x >> 32) & 0xFFFFFFFFULL; };
            auto limbAdd = [&](std::initializer_list<uint64_t> addends, uint32_t carrybank, uint64_t outword[2]) {
                uint64_t cin = 0;
                for (uint32_t l = 0; l < HB; ++l) {
                    uint64_t sum = cin;
                    for (uint64_t x : addends) sum += (l == 0 ? lo(x) : hi(x));
                    outword[l] = sum & 0xFFFFFFFFULL;
                    const uint64_t cout = sum >> 32;
                    if (cout > 7) return false; // must fit 3 carry bits
                    for (uint32_t j = 0; j < 3; ++j)
                        trace[COL_CARRY + carrybank * (3 * HB) + l * 3 + j][row] = Fp((cout >> j) & 1);
                    cin = cout;
                }
                return true;
            };

            uint64_t T1w[2] = {0, 0}, T2w[2] = {0, 0}, OSa[2] = {0, 0}, OSe[2] = {0, 0};
            if (!limbAdd({h, S1, ch, K, blk.W[t]}, 0, T1w)) return false;
            if (!limbAdd({S0, maj}, 1, T2w)) return false;
            const uint64_t T1full = T1w[0] | (T1w[1] << 32);
            const uint64_t T2full = T2w[0] | (T2w[1] << 32);
            if (!limbAdd({T1full, T2full}, 2, OSa)) return false;
            if (!limbAdd({d, T1full}, 3, OSe)) return false;

            for (uint32_t l = 0; l < HB; ++l) {
                trace[COL_T1 + l][row] = Fp(static_cast<uint32_t>(T1w[l]));
                trace[COL_T2 + l][row] = Fp(static_cast<uint32_t>(T2w[l]));
            }

            if (t >= 16) {
                const uint64_t wm2 = blk.W[t - 2], wm15 = blk.W[t - 15];
                const uint64_t sig1 = Rotr64(wm2, SS1[0]) ^ Rotr64(wm2, SS1[1]) ^ (wm2 >> SS1[2]);
                const uint64_t sig0 = Rotr64(wm15, SS0[0]) ^ Rotr64(wm15, SS0[1]) ^ (wm15 >> SS0[2]);
                uint64_t dummy[2];
                if (!limbAdd({sig1, blk.W[t - 7], sig0, blk.W[t - 16]}, 4, dummy)) return false;
                if (((sig1 + blk.W[t - 7] + sig0 + blk.W[t - 16])) != blk.W[t]) return false;
            }

            const uint64_t newe = d + T1full;
            const uint64_t newa = T1full + T2full;
            const uint64_t OSvals[8] = {newa, a, bb, c, newe, e, f, g};
            for (uint32_t w = 0; w < 8; ++w)
                for (uint32_t l = 0; l < HB; ++l)
                    trace[COL_OS + w * HB + l][row] = Fp(LimbOf(OSvals[w], l));

            s[7] = g; s[6] = f; s[5] = e; s[4] = newe; s[3] = c; s[2] = bb; s[1] = a; s[0] = newa;

            // sliding window: WIN[j] = W[t-j] (zero before the block's start)
            for (uint32_t j = 0; j <= 16; ++j) {
                const uint64_t wv = (j <= t) ? blk.W[t - j] : 0;
                for (uint32_t l = 0; l < HB; ++l)
                    trace[COL_WIN + j * HB + l][row] = Fp(LimbOf(wv, l));
            }
        }
        if (std::memcmp(s, blk.fs, sizeof(s)) != 0) return false; // in-loop vs plan

        // ---- HBUS holds Hin on every row of the block ----
        for (uint32_t t = 0; t < ROWS; ++t)
            for (uint32_t w = 0; w < 8; ++w)
                for (uint32_t l = 0; l < HB; ++l)
                    trace[COL_HBUS + w * HB + l][b * ROWS + t] = Fp(LimbOf(blk.Hin[w], l));

        // ---- feed-forward at row 79: HOUT = HBUS + OS with boolean carries ----
        {
            const uint32_t row79 = b * ROWS + 79;
            for (uint32_t w = 0; w < 8; ++w) {
                const uint64_t sum_lo = (blk.Hin[w] & 0xFFFFFFFFULL) + (blk.fs[w] & 0xFFFFFFFFULL);
                const uint64_t c_lo = sum_lo >> 32;
                const uint64_t sum_hi = (blk.Hin[w] >> 32) + (blk.fs[w] >> 32) + c_lo;
                const uint64_t c_hi = (sum_hi >> 32) & 1; // mod-2^64 overflow dropped
                if (c_lo > 1) return false;
                trace[COL_FFC + w * HB + 0][row79] = Fp(static_cast<uint32_t>(c_lo));
                trace[COL_FFC + w * HB + 1][row79] = Fp(static_cast<uint32_t>(c_hi));
                if (((sum_lo & 0xFFFFFFFFULL) | ((sum_hi & 0xFFFFFFFFULL) << 32)) != blk.Hout[w]) return false;
            }
        }

        // ---- HOUT bus: FF at 79, hold/shift across the gap ----
        {
            uint64_t cur8[8];
            for (int i = 0; i < 8; ++i) cur8[i] = blk.Hout[i];
            auto write_hout = [&](uint32_t t) {
                for (uint32_t w = 0; w < 8; ++w)
                    for (uint32_t l = 0; l < HB; ++l)
                        trace[COL_HOUT + w * HB + l][b * ROWS + t] = Fp(LimbOf(cur8[w], l));
            };
            write_hout(79);
            for (uint32_t t = 80; t < ROWS; ++t) {
                const uint32_t prev = t - 1;
                const bool shifted = ((b == 1 || b == 3 || b == 5) && prev >= 80 && prev <= 86) ||
                                     (b == 7 && prev >= 80 && prev <= 82);
                if (shifted) {
                    for (int j = 0; j < 7; ++j) cur8[j] = cur8[j + 1];
                    cur8[7] = 0;
                }
                write_hout(t);
            }
        }

        // ---- gap-row bank fills ----
        {
            // banks 0/1 at row 80: a'/e' of the last round (C4 range binding).
            const uint32_t row80 = b * ROWS + 80;
            for (uint32_t i = 0; i < WB; ++i) {
                trace[COL_BITS + 0 * WB + i][row80] = Fp((blk.fs[0] >> i) & 1);
                trace[COL_BITS + 1 * WB + i][row80] = Fp((blk.fs[4] >> i) & 1);
            }
            // bank 6 on decomposition rows: the fronted HOUT word.
            for (uint32_t t = 80; t < ROWS; ++t) {
                if (!IsDecompRow(b, t)) continue;
                const uint64_t wv = blk.Hout[t - 80];
                for (uint32_t i = 0; i < WB; ++i)
                    trace[COL_BITS + 6 * WB + i][b * ROWS + t] = Fp((wv >> i) & 1);
            }
        }
    }

    // ---- global bus simulation (MBUSA / MBUSB / LANE) ----
    {
        uint64_t A[8] = {0}, B[8] = {0};
        Fp LN[8] = {Fp::Zero(), Fp::Zero(), Fp::Zero(), Fp::Zero(),
                    Fp::Zero(), Fp::Zero(), Fp::Zero(), Fp::Zero()};
        for (uint32_t r = 0; r < N; ++r) {
            const uint32_t b = r / ROWS, t = r % ROWS;
            for (uint32_t w = 0; w < 8; ++w)
                for (uint32_t l = 0; l < HB; ++l) {
                    trace[COL_MBUSA + w * HB + l][r] = Fp(LimbOf(A[w], l));
                    trace[COL_MBUSB + w * HB + l][r] = Fp(LimbOf(B[w], l));
                }
            for (uint32_t j = 0; j < 8; ++j) trace[COL_LANE + j][r] = LN[j];
            // transition r -> r+1 (row N-1 has no outgoing constraint)
            const bool loadA0 = (b == 1 || b == 5) && t >= 80 && t <= 87;
            const bool loadA36 = b == 3 && t >= 80 && t <= 87;
            const bool loadB5c = b == 3 && t >= 80 && t <= 87;
            const bool consShiftA = (b == 3 || b == 4 || b == 7) && t <= 6;
            const bool consShiftB = b == 6 && t <= 6;
            if (loadA0 || loadA36) {
                const uint64_t front = wp.blk[b].Hout[t - 80];
                const uint64_t ins = loadA36 ? (front ^ XPAD_I) : front;
                for (int j = 0; j < 7; ++j) A[j] = A[j + 1];
                A[7] = ins;
            } else if (consShiftA) {
                for (int j = 0; j < 7; ++j) A[j] = A[j + 1];
                A[7] = 0;
            }
            if (loadB5c) {
                const uint64_t ins = wp.blk[b].Hout[t - 80] ^ XPAD_O;
                for (int j = 0; j < 7; ++j) B[j] = B[j + 1];
                B[7] = ins;
            } else if (consShiftB) {
                for (int j = 0; j < 7; ++j) B[j] = B[j + 1];
                B[7] = 0;
            }
            if (b == 7 && t >= 80 && t <= 83) {
                // Split the fronted Hout word into (hi32, lo32) and shift the
                // 8-lane bus by two, tail-inserting hi then lo. No byte reversal.
                const uint64_t wv = wp.blk[7].Hout[t - 80];
                const uint64_t hi = (wv >> 32) & 0xFFFFFFFFULL;
                const uint64_t lo = wv & 0xFFFFFFFFULL;
                for (int j = 0; j < 6; ++j) LN[j] = LN[j + 2];
                LN[6] = Fp(hi);
                LN[7] = Fp(lo);
            }
        }
        memory_cleanse(A, sizeof(A));
        memory_cleanse(B, sizeof(B));
        memory_cleanse(LN, sizeof(LN));
    }

    // ---- the Poseidon commitment in block 7's gap ----
    {
        // 8x32-bit injective packing of the authority_secret into rate lanes 0..7.
        const std::array<Fp, 8> limbs =
            BytesToLimbs8(std::span<const unsigned char>(wp.authority_secret, 32));
        for (uint32_t w = 0; w < 8; ++w)
            if (trace[COL_LANE + w][ROW_POSE_IN] != limbs[w]) return false; // bus vs packing
        const auto& mds = MdsMatrix();
        const auto& prc = PoseidonRC();
        std::array<Fp, PWIDTH> st{};
        for (uint32_t w = 0; w < 8; ++w) st[w] = limbs[w];
        st[11] = Fp(static_cast<uint64_t>(8)); // length-domain-separation
        for (uint32_t r = ROW_POSE_IN; r <= ROW_POSE_OUT; ++r) {
            const uint32_t pr = r - ROW_POSE_IN; // round index (0..30; 30 = output row)
            const bool is_round = (r < ROW_POSE_OUT);
            const bool is_full = is_round && IsPoseFull(pr);
            std::array<Fp, PWIDTH> arc{}, sb{};
            for (uint32_t i = 0; i < PWIDTH; ++i) {
                trace[COL_PSTATE + i][r] = st[i];
                arc[i] = st[i] + (is_round ? prc[pr * PWIDTH + i] : Fp::Zero());
                sb[i] = arc[i].PowSeven();
                trace[COL_PSBOX + i][r] = sb[i];
            }
            if (is_round) {
                std::array<Fp, PWIDTH> ns{};
                for (uint32_t i = 0; i < PWIDTH; ++i) {
                    Fp acc = Fp::Zero();
                    for (uint32_t j = 0; j < PWIDTH; ++j) {
                        const Fp fed = (j == 0) ? sb[0] : (is_full ? sb[j] : arc[j]);
                        acc = acc + mds[i * PWIDTH + j] * fed;
                    }
                    ns[i] = acc;
                }
                st = ns;
            }
        }
        // The in-trace commitment must equal the native AuthorityCommitment.
        const std::array<Fp, 4> cx4 = BytesToFp4(wp.cx);
        for (uint32_t w = 0; w < 4; ++w)
            if (trace[COL_PSTATE + w][ROW_POSE_OUT] != cx4[w]) return false;
        memory_cleanse(st.data(), st.size() * sizeof(Fp));
    }
    return true;
}

//! Native self-check of every constraint over the built trace (prover gate).
bool CheckTrace(const TraceCols& trace, const TraceCols& ctrl,
                const std::vector<BoundaryPoint>& boundary)
{
    std::vector<Fp> cur(HKDF_NUM_COLUMNS), nxt(HKDF_NUM_COLUMNS), ctv(NUM_CTRL);
    for (uint32_t r = 0; r < N; ++r) {
        const uint32_t rn = (r + 1) % N;
        for (uint32_t c = 0; c < HKDF_NUM_COLUMNS; ++c) { cur[c] = trace[c][r]; nxt[c] = trace[c][rn]; }
        for (uint32_t c = 0; c < NUM_CTRL; ++c) ctv[c] = ctrl[c][r];
        RowView v{cur.data(), nxt.data(), ctv.data()};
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

HkdfAirStats GetHkdfAirStats()
{
    HkdfAirStats s;
    s.num_columns = HKDF_NUM_COLUMNS;
    s.transition_constraints = NumTransitionConstraints();
    s.boundary_constraints = 6 * 16 + 2 * 16 + 8 + 4 + 36; // word-aligned seed
    s.max_constraint_degree = 7; // the Poseidon x^7 S-box helper
    s.rows = N;
    return s;
}

// ============================================================================
// The prover (core)
// ============================================================================

namespace {

// Zero-knowledge trace blinding. The masked DEEP-composition degree is
// deg(Q) = 7*(N + HKDF_BLIND_DEGREE) - N = 6N + 7B (the Poseidon x^7 S-box on a
// masked column of degree N+B is the dominant term). The FRI low-degree bound is
// MAX_CONSTRAINT_DEGREE*N. This static_assert is the budget half of the trace blinding
// soundness argument: masking never pushes an honest proof past the bound.
static_assert(6u * N + 7u * HKDF_BLIND_DEGREE < stark::MAX_CONSTRAINT_DEGREE * N,
              "HKDF_BLIND_DEGREE must keep the masked DEEP composition within the FRI degree bound");

//! Derive the per-proof blinding key from the PRIVATE seed AND the FULL public
//! statement. The hiding this key provides is COMPUTATIONAL: it holds under the
//! PRF/one-wayness assumption on SHA-512 (and HMAC-SHA512 in the per-column
//! stream), NOT information-theoretically — the rank-29 masking argument shows
//! only that the mask has the CAPACITY to make the openings uniform; their
//! unpredictability rests on the PRF over the secret seed. The blinding is
//! deliberately deterministic (reproducible), NOT a per-proof CSPRNG.
//!
//! The key absorbs exactly the field set and order that
//! AbsorbPublicPreamble feeds the Fiat-Shamir channel (binding32, N, seed_len,
//! ctx_len, ctx, cx), then the secret seed. hkdf_air treats binding32 as OPAQUE, so a
//! caller could pass a binding32 that does not commit ctx/cx/seed_len; keying the
//! mask on the whole statement (not just binding32) makes it impossible for the
//! mask to desync from the transcript for any caller. The blind-domain tag keeps
//! this hash independent of the transcript (which uses TRANSCRIPT_TAG over the
//! same fields), so the mask is never equal to a transcript value.
void DeriveBlindKey(std::span<const unsigned char> wallet_seed,
                    std::span<const unsigned char> binding32, uint32_t seed_len,
                    std::span<const unsigned char> ctx, std::span<const unsigned char> cx,
                    unsigned char out64[64])
{
    static const char kTag[] = "QD4/v1/hkdf-air-blind/v1";
    CSHA512 h;
    h.Write(reinterpret_cast<const unsigned char*>(kTag), sizeof(kTag) - 1);
    h.Write(binding32.data(), binding32.size());
    // Same field set + LE encodings as AbsorbPublicPreamble.
    const unsigned char len_buf[4] = {static_cast<unsigned char>(N & 0xFF),
                                      static_cast<unsigned char>((N >> 8) & 0xFF),
                                      static_cast<unsigned char>((N >> 16) & 0xFF),
                                      static_cast<unsigned char>((N >> 24) & 0xFF)};
    h.Write(len_buf, 4);
    const unsigned char sl[2] = {static_cast<unsigned char>(seed_len & 0xFF),
                                 static_cast<unsigned char>((seed_len >> 8) & 0xFF)};
    h.Write(sl, 2);
    const unsigned char cl[2] = {static_cast<unsigned char>(ctx.size() & 0xFF),
                                 static_cast<unsigned char>((ctx.size() >> 8) & 0xFF)};
    h.Write(cl, 2);
    if (!ctx.empty()) h.Write(ctx.data(), ctx.size());
    h.Write(cx.data(), cx.size());
    // Secret keying material last.
    h.Write(wallet_seed.data(), wallet_seed.size());
    h.Finalize(out64);
}

//! Mask a committed column's coefficient vector in place: given the honest
//! interpolant P_c (length N), produce M_c = P_c + r_c(x)*(x^N - 1) where
//! deg(r_c) = HKDF_BLIND_DEGREE and r_c's coefficients are a PRF stream keyed by
//! DeriveBlindKey. On the trace domain H (the N-th roots of unity) x^N - 1
//! vanishes, so M_c|_H = P_c|_H exactly: every transition/boundary constraint
//! that held for P_c still holds for M_c, and the verifier is UNCHANGED. Off H
//! the value is M_c(x) = P_c(x) + r_c(x)*Z_H(x); a column is opened at only
//! 2 OOD + 27 query = 29 off-domain points, and since Z_H(x_i) != 0 there and
//! deg(r_c)+1 = 65 > 29, the 29-by-65 matrix diag(Z_H(x_i))*Vandermonde(x_i) has
//! full row rank 29, so the openings are a witness-independent uniform vector.
void BlindColumn(std::vector<Fp>& coeffs, const unsigned char blind_key[64], uint32_t col)
{
    const uint32_t B = HKDF_BLIND_DEGREE;
    std::vector<Fp> rho(B + 1);
    uint32_t produced = 0, counter = 0;
    while (produced <= B) {
        unsigned char msg[8] = {
            static_cast<unsigned char>(col & 0xFF), static_cast<unsigned char>((col >> 8) & 0xFF),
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
    for (uint32_t k = 0; k <= B; ++k) {
        coeffs[k] = coeffs[k] - rho[k]; // -r_c(x)
        coeffs[N + k] = rho[k];         // +r_c(x)*x^N  => + r_c(x)*(x^N - 1) total
    }
    memory_cleanse(rho.data(), rho.size() * sizeof(Fp));
}

//! Full pipeline. `forced_cx32` non-null builds the TEST-ONLY adversarial
//! proof: honest witness trace, but the journal/boundary/transcript all claim
//! the forced Cx and the fail-closed self-check is skipped, so only the
//! verifier can reject it. `blind` gates the zero-knowledge masking; it is
//! true on every production path and only disabled by the TEST-ONLY unblinded
//! entry point that the ZK recovery test uses as its attack baseline.
std::vector<unsigned char> ProveCore(std::span<const unsigned char> wallet_seed,
                                     std::span<const unsigned char> leaf_context,
                                     std::span<const unsigned char> binding32,
                                     const unsigned char* forced_cx32,
                                     std::vector<unsigned char>* cx_out,
                                     bool blind = true,
                                     int64_t mut_row = -1, uint32_t mut_col = 0, uint64_t mut_delta = 0)
{
    if (binding32.size() != 32) return {};
    PublicPlan plan;
    if (!BuildPublicPlan(static_cast<uint32_t>(wallet_seed.size()), leaf_context, plan)) return {};

    WitnessPlan wp;
    if (!BuildWitnessPlan(wallet_seed, plan, wp)) return {};

    std::vector<unsigned char> journal_cx(32);
    if (forced_cx32) std::memcpy(journal_cx.data(), forced_cx32, 32);
    else std::memcpy(journal_cx.data(), wp.cx, 32);

    const uint32_t FRI_LAYERS = CanonicalFriLayers(N);
    const uint64_t LDE = static_cast<uint64_t>(N) * HKDF_BLOWUP_FACTOR;

    TraceCols trace, ctrl;
    if (!BuildTrace(wp, trace)) return {};
    BuildControls(plan, ctrl);

    // TEST-ONLY malleability injection: perturb one committed cell and skip the
    // self-check so only the VERIFIER can reject it (proves the gap-cell
    // constraints).
    const bool mutating = mut_row >= 0;
    if (mutating) trace[mut_col][static_cast<size_t>(mut_row)] =
        trace[mut_col][static_cast<size_t>(mut_row)] + Fp(mut_delta);

    auto cleanse_trace = [&trace]() {
        for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    };

    const uint32_t num_boundary = NumBoundary(plan);
    std::vector<Fp> bc_placeholder(num_boundary, Fp::Zero());
    std::vector<BoundaryPoint> boundary = BuildBoundary(plan, journal_cx, bc_placeholder);

    if (!forced_cx32 && !mutating && !CheckTrace(trace, ctrl, boundary)) {
        cleanse_trace();
        return {};
    }

    // ----- Interpolate + blind + LDE (committed trace, column-parallel). -----
    unsigned char blind_key[64] = {0};
    if (blind) DeriveBlindKey(wallet_seed, binding32, plan.seed_len, plan.ctx, journal_cx, blind_key);
    const Fp omega_trace = Fp::RootOfUnity(N);
    const Fp coset_shift = Fp(Fp::GENERATOR);
    std::vector<std::vector<Fp>> trace_polys(HKDF_NUM_COLUMNS);
    std::vector<std::vector<Fp>> lde(HKDF_NUM_COLUMNS);
    ParallelFor(HKDF_NUM_COLUMNS, 2, [&](uint64_t cb, uint64_t ce) {
        for (uint64_t col = cb; col < ce; ++col) {
            trace_polys[col] = trace[col];
            stark::INTT(trace_polys[col], omega_trace);
            // Mask the (now degree-<N) interpolant with r_c(x)*(x^N - 1). Both the
            // committed LDE below and the OOD evaluations further down read the
            // masked coefficient vector, so trace and OOD frames are consistently
            // hidden; on-domain values (hence every constraint) are unchanged.
            if (blind) BlindColumn(trace_polys[col], blind_key, static_cast<uint32_t>(col));
            lde[col] = stark::EvaluateOnCoset(trace_polys[col], static_cast<uint32_t>(LDE), coset_shift);
        }
    });
    memory_cleanse(blind_key, sizeof(blind_key));
    // Control columns LDE (not committed).
    std::vector<std::vector<Fp>> ctrl_polys(NUM_CTRL);
    std::vector<std::vector<Fp>> ctrl_lde(NUM_CTRL);
    ParallelFor(NUM_CTRL, 2, [&](uint64_t cb, uint64_t ce) {
        for (uint64_t col = cb; col < ce; ++col) {
            ctrl_polys[col] = ctrl[col];
            stark::INTT(ctrl_polys[col], omega_trace);
            ctrl_lde[col] = stark::EvaluateOnCoset(ctrl_polys[col], static_cast<uint32_t>(LDE), coset_shift);
        }
    });

    auto cleanse_all = [&]() {
        cleanse_trace();
        for (auto& poly : trace_polys) memory_cleanse(poly.data(), poly.size() * sizeof(Fp));
        for (auto& col : lde) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    };

    // ----- Trace commitment. -----
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> trace_leaves(LDE);
    ParallelFor(LDE, 1u << 14, [&](uint64_t b, uint64_t e) {
        std::vector<Fp> leaf(HKDF_NUM_COLUMNS);
        for (uint64_t i = b; i < e; ++i) {
            for (uint32_t col = 0; col < HKDF_NUM_COLUMNS; ++col) leaf[col] = lde[col][i];
            trace_leaves[i] = PoseidonHash(leaf.data(), HKDF_NUM_COLUMNS);
        }
    });
    MerkleTree trace_tree = BuildMerkleParallel(trace_leaves);
    trace_leaves.clear(); trace_leaves.shrink_to_fit();

    // ----- Fiat-Shamir. -----
    FiatShamirChannel channel;
    AbsorbPublicPreamble(channel, binding32, plan.seed_len, plan.ctx, journal_cx);
    channel.AbsorbDigest(trace_tree.Root());
    HkdfCoeffs coeffs;
    SqueezeHkdfCoeffs(channel, num_boundary, coeffs);
    boundary = BuildBoundary(plan, journal_cx, coeffs.bc);

    // ----- Constraint composition on the LDE. -----
    const Fp omega_lde = Fp::RootOfUnity(LDE);
    std::vector<Fp> zh_inv(HKDF_BLOWUP_FACTOR);
    {
        const Fp shift_n = coset_shift.Pow(N);
        const Fp w_n = omega_lde.Pow(N);
        Fp acc = shift_n;
        for (uint32_t k = 0; k < HKDF_BLOWUP_FACTOR; ++k) { zh_inv[k] = acc - Fp::One(); acc = acc * w_n; }
        BatchInverse(zh_inv);
    }

    std::vector<Fp> constraint_lde(LDE, Fp::Zero());
    {
        constexpr uint64_t CHUNK = 1u << 14;
        const uint64_t num_chunks = (LDE + CHUNK - 1) / CHUNK;
        ParallelFor(num_chunks, 2, [&](uint64_t cb, uint64_t ce) {
            std::vector<Fp> xs(CHUNK), denom(CHUNK);
            std::vector<Fp> cur(HKDF_NUM_COLUMNS), nxt(HKDF_NUM_COLUMNS), ctv(NUM_CTRL);
            for (uint64_t chunk_idx = cb; chunk_idx < ce; ++chunk_idx) {
                const uint64_t begin = chunk_idx * CHUNK;
                const uint64_t end = std::min(LDE, begin + CHUNK);
                const uint64_t n = end - begin;
                Fp x = coset_shift * omega_lde.Pow(begin);
                for (uint64_t j = 0; j < n; ++j) { xs[j] = x; x = x * omega_lde; }
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j;
                    const uint64_t next_i = (i + HKDF_BLOWUP_FACTOR) % LDE;
                    for (uint32_t c = 0; c < HKDF_NUM_COLUMNS; ++c) { cur[c] = lde[c][i]; nxt[c] = lde[c][next_i]; }
                    for (uint32_t c = 0; c < NUM_CTRL; ++c) ctv[c] = ctrl_lde[c][i];
                    RowView v{cur.data(), nxt.data(), ctv.data()};
                    CompositionVisitor comp{coeffs.tc.data()};
                    EmitConstraints(v, comp);
                    constraint_lde[i] = comp.acc * zh_inv[i % HKDF_BLOWUP_FACTOR];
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

    // ----- Constraint commitment. -----
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> constraint_leaves(LDE);
    ParallelFor(LDE, 1u << 14, [&](uint64_t b, uint64_t e) {
        for (uint64_t i = b; i < e; ++i) constraint_leaves[i] = PoseidonHash(&constraint_lde[i], 1);
    });
    MerkleTree constraint_tree = BuildMerkleParallel(constraint_leaves);
    constraint_leaves.clear(); constraint_leaves.shrink_to_fit();

    channel.AbsorbDigest(constraint_tree.Root());
    const Fp z = channel.SqueezeField();
    const Fp z_g = z * omega_trace;

    // ----- OOD evaluations. -----
    std::vector<std::vector<Fp>> ood_trace(2, std::vector<Fp>(HKDF_NUM_COLUMNS));
    ParallelFor(HKDF_NUM_COLUMNS, 2, [&](uint64_t cb, uint64_t ce) {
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
        for (uint32_t c = 0; c < HKDF_NUM_COLUMNS; ++c) channel.AbsorbFp(ood_trace[f][c]);
    channel.AbsorbFp(ood_constraint);

    // ----- DEEP. -----
    std::vector<Fp> alphas(HKDF_NUM_COLUMNS), betas(HKDF_NUM_COLUMNS);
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
                for (uint64_t j = 0; j < n; ++j) { dz[j] = x - z; dzg[j] = x - z_g; if (dz[j].IsZero() || dzg[j].IsZero()) ok_chunk = false; x = x * omega_lde; }
                if (!ok_chunk) continue;
                BatchInverse(std::span<Fp>(dz.data(), n));
                BatchInverse(std::span<Fp>(dzg.data(), n));
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j;
                    Fp val = Fp::Zero();
                    for (uint32_t c = 0; c < HKDF_NUM_COLUMNS; ++c) {
                        val = val + alphas[c] * (lde[c][i] - ood_trace[0][c]) * dz[j];
                        val = val + betas[c] * (lde[c][i] - ood_trace[1][c]) * dzg[j];
                    }
                    val = val + gamma * (constraint_lde[i] - ood_constraint) * dz[j];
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
    if (!stark::FinalFriPolynomialLength(static_cast<uint32_t>(cur_size), HKDF_BLOWUP_FACTOR, final_poly_len)) {
        cleanse_all();
        return {};
    }
    std::vector<Fp> fri_final = cur_evals;
    stark::INTT(fri_final, Fp::RootOfUnity(cur_size));
    for (uint32_t i = 0; i < final_poly_len; ++i) channel.AbsorbFp(fri_final[i]);

    // ----- Grinding. -----
    uint64_t grinding_nonce = 0;
    while (channel.GrindingZeroBits(grinding_nonce) < HKDF_GRINDING_BITS) ++grinding_nonce;
    channel.AbsorbGrindingNonce(grinding_nonce);

    // ----- Query indices. -----
    std::vector<uint64_t> query_indices;
    query_indices.reserve(HKDF_NUM_QUERIES);
    while (query_indices.size() < HKDF_NUM_QUERIES) {
        const uint64_t idx = channel.SqueezeIndex(LDE);
        bool dup = false;
        for (uint64_t prev : query_indices) if (prev == idx) { dup = true; break; }
        if (!dup) query_indices.push_back(idx);
    }

    // ----- Serialize. -----
    std::vector<unsigned char> proof;
    proof.reserve(HkdfProofExactLength(plan.ctx.size()));
    for (uint8_t b : HKDF_PROOF_MAGIC) proof.push_back(b);
    WriteU8(proof, HKDF_PROOF_VERSION);
    WriteU32LE(proof, N);
    WriteU32LE(proof, HKDF_NUM_COLUMNS);
    WriteU32LE(proof, HKDF_BLOWUP_FACTOR);
    WriteU32LE(proof, HKDF_NUM_QUERIES);
    WriteU32LE(proof, FRI_LAYERS);
    WriteU64LE(proof, grinding_nonce);
    WriteU16LE(proof, static_cast<uint16_t>(plan.seed_len));
    WriteU16LE(proof, static_cast<uint16_t>(plan.ctx.size())); // context LENGTH only
    proof.insert(proof.end(), journal_cx.begin(), journal_cx.end());
    WriteDigest(proof, trace_tree.Root());
    WriteDigest(proof, constraint_tree.Root());
    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < HKDF_NUM_COLUMNS; ++c) WriteFp(proof, ood_trace[f][c]);
    WriteFp(proof, ood_constraint);
    for (uint32_t i = 0; i < FRI_LAYERS; ++i) WriteDigest(proof, fri_roots[i]);
    for (uint32_t i = 0; i < final_poly_len; ++i) WriteFp(proof, fri_final[i]);
    for (uint32_t q = 0; q < HKDF_NUM_QUERIES; ++q) {
        const uint64_t idx = query_indices[q];
        for (uint32_t c = 0; c < HKDF_NUM_COLUMNS; ++c) WriteFp(proof, lde[c][idx]);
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

    if (cx_out) cx_out->assign(wp.cx, wp.cx + 32);
    cleanse_all();
    return proof;
}

} // namespace

std::vector<unsigned char> ProveAuthorityDerivation(std::span<const unsigned char> wallet_seed,
                                                    std::span<const unsigned char> leaf_context,
                                                    std::span<const unsigned char> binding32,
                                                    std::vector<unsigned char>& cx_out)
{
    return ProveCore(wallet_seed, leaf_context, binding32, nullptr, &cx_out);
}

std::vector<unsigned char> ProveAuthorityDerivationForgedCx(std::span<const unsigned char> wallet_seed,
                                                            std::span<const unsigned char> leaf_context,
                                                            std::span<const unsigned char> forced_cx32,
                                                            std::span<const unsigned char> binding32)
{
    if (forced_cx32.size() != 32) return {};
    return ProveCore(wallet_seed, leaf_context, binding32, forced_cx32.data(), nullptr);
}

std::vector<unsigned char> ProveAuthorityDerivationUnblinded_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> leaf_context,
    std::span<const unsigned char> binding32, std::vector<unsigned char>& cx_out)
{
    return ProveCore(wallet_seed, leaf_context, binding32, nullptr, &cx_out, /*blind=*/false);
}

std::vector<unsigned char> ProveAuthorityDerivation_GapMutate_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> leaf_context,
    std::span<const unsigned char> binding32, uint32_t row, uint32_t col, uint64_t delta)
{
    return ProveCore(wallet_seed, leaf_context, binding32, nullptr, nullptr, /*blind=*/true,
                     static_cast<int64_t>(row), col, delta);
}

std::array<unsigned char, 64> DeriveBlindKey_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32,
    uint32_t seed_len, std::span<const unsigned char> leaf_context, std::span<const unsigned char> cx)
{
    std::array<unsigned char, 64> out{};
    DeriveBlindKey(wallet_seed, binding32, seed_len, leaf_context, cx, out.data());
    return out;
}

// ============================================================================
// The verifier
// ============================================================================

bool VerifyAuthorityDerivationProofCore(const HkdfStarkProof& proof,
                                        std::span<const unsigned char> binding32,
                                        std::span<const unsigned char> leaf_context)
{
    if (!ValidateHkdfParams(proof)) return false;
    if (binding32.size() != 32) return false;
    // leaf_context is supplied out of band; bind its length to the journal
    // (the transcript + b5 reconstruction bind its bytes).
    if (leaf_context.size() != proof.ctx_len) return false;
    if (proof.queries.size() != proof.num_queries) return false;
    if (proof.ood_trace_evals.size() != 2) return false;
    for (const auto& frame : proof.ood_trace_evals) if (frame.size() != proof.num_columns) return false;
    if (proof.ood_constraint_evals.size() != 1) return false;
    if (proof.fri_commitments.size() != proof.fri_layers) return false;

    // Rebuild everything public from the journal + the supplied context.
    PublicPlan plan;
    if (!BuildPublicPlan(proof.seed_len, leaf_context, plan)) return false;
    TraceCols ctrl;
    BuildControls(plan, ctrl);
    const uint32_t num_boundary = NumBoundary(plan);

    // Fiat-Shamir replay.
    FiatShamirChannel channel;
    AbsorbPublicPreamble(channel, binding32, plan.seed_len, plan.ctx, proof.cx);
    channel.AbsorbDigest(proof.trace_commitment);
    HkdfCoeffs coeffs;
    SqueezeHkdfCoeffs(channel, num_boundary, coeffs);
    const std::vector<BoundaryPoint> boundary = BuildBoundary(plan, proof.cx, coeffs.bc);

    channel.AbsorbDigest(proof.constraint_commitment);
    const Fp z = channel.SqueezeField();
    const Fp g = Fp::RootOfUnity(N);
    const Fp z_g = z * g;

    for (const auto& frame : proof.ood_trace_evals) for (const Fp& val : frame) channel.AbsorbFp(val);
    channel.AbsorbFp(proof.ood_constraint_evals[0]);

    // Control values at z.
    const Fp omega_trace = Fp::RootOfUnity(N);
    std::vector<Fp> ctrl_at_z(NUM_CTRL);
    for (uint32_t c = 0; c < NUM_CTRL; ++c) {
        std::vector<Fp> poly = ctrl[c];
        stark::INTT(poly, omega_trace);
        ctrl_at_z[c] = stark::EvaluatePolynomial(poly, z);
    }

    // OOD composition identity.
    {
        RowView v{proof.ood_trace_evals[0].data(), proof.ood_trace_evals[1].data(), ctrl_at_z.data()};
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

    std::vector<Fp> fri_alphas;
    fri_alphas.reserve(proof.fri_layers);
    for (uint32_t i = 0; i < proof.fri_layers; ++i) { channel.AbsorbDigest(proof.fri_commitments[i]); fri_alphas.push_back(channel.SqueezeField()); }
    for (const Fp& coeff : proof.fri_final_coeffs) channel.AbsorbFp(coeff);

    if (channel.GrindingZeroBits(proof.grinding_nonce) < HKDF_GRINDING_BITS) return false;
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
        const auto constraint_leaf = PoseidonHash(&qp.constraint_value, 1);
        if (!VerifyMerklePathLocal(proof.constraint_commitment, idx, constraint_leaf, qp.constraint_path)) return false;
        const Fp x = coset_shift * g_lde.Pow(idx);
        Fp deep_val;
        if (!ComputeDeepValueLocal(qp.trace_values, qp.constraint_value, proof.ood_trace_evals,
                                   proof.ood_constraint_evals, x, z, z_g, alphas, betas, gammas, deep_val))
            return false;
        deep_values.push_back(deep_val);
    }
    return VerifyFRILocal(proof, fri_alphas, query_indices, deep_values, lde_domain_size, coset_shift);
}

bool ComputeOodAndQueryPoints_TESTONLY(const HkdfStarkProof& proof,
                                       std::span<const unsigned char> binding32,
                                       std::span<const unsigned char> leaf_context,
                                       HkdfOodQueryPoints& out)
{
    if (!ValidateHkdfParams(proof)) return false;
    if (binding32.size() != 32) return false;
    if (leaf_context.size() != proof.ctx_len) return false;
    if (proof.ood_trace_evals.size() != 2) return false;
    if (proof.fri_commitments.size() != proof.fri_layers) return false;

    PublicPlan plan;
    if (!BuildPublicPlan(proof.seed_len, leaf_context, plan)) return false;
    const uint32_t num_boundary = NumBoundary(plan);

    // Replay the verifier's Fiat-Shamir transcript up to the query indices.
    FiatShamirChannel channel;
    AbsorbPublicPreamble(channel, binding32, plan.seed_len, plan.ctx, proof.cx);
    channel.AbsorbDigest(proof.trace_commitment);
    HkdfCoeffs coeffs;
    SqueezeHkdfCoeffs(channel, num_boundary, coeffs);
    channel.AbsorbDigest(proof.constraint_commitment);
    const Fp z = channel.SqueezeField();
    const Fp g = Fp::RootOfUnity(N);
    out.z = z;
    out.z_g = z * g;
    for (const auto& frame : proof.ood_trace_evals) for (const Fp& val : frame) channel.AbsorbFp(val);
    channel.AbsorbFp(proof.ood_constraint_evals[0]);
    for (uint32_t i = 0; i < proof.num_columns; ++i) (void)channel.SqueezeField(); // alphas
    for (uint32_t i = 0; i < proof.num_columns; ++i) (void)channel.SqueezeField(); // betas
    (void)channel.SqueezeField();                                                 // gamma
    for (uint32_t i = 0; i < proof.fri_layers; ++i) {
        channel.AbsorbDigest(proof.fri_commitments[i]);
        (void)channel.SqueezeField();
    }
    for (const Fp& coeff : proof.fri_final_coeffs) channel.AbsorbFp(coeff);
    if (channel.GrindingZeroBits(proof.grinding_nonce) < HKDF_GRINDING_BITS) return false;
    channel.AbsorbGrindingNonce(proof.grinding_nonce);

    const uint64_t lde_domain_size = static_cast<uint64_t>(N) * proof.blowup_factor;
    const Fp g_lde = Fp::RootOfUnity(lde_domain_size);
    const Fp coset_shift = Fp::FromRaw(stark::COSET_SHIFT);
    std::vector<uint64_t> query_indices;
    query_indices.reserve(proof.num_queries);
    while (query_indices.size() < proof.num_queries) {
        const uint64_t idx = channel.SqueezeIndex(lde_domain_size);
        bool dup = false;
        for (uint64_t prev : query_indices) if (prev == idx) { dup = true; break; }
        if (!dup) query_indices.push_back(idx);
    }
    out.query_x.clear();
    out.query_x.reserve(query_indices.size());
    for (uint64_t idx : query_indices) out.query_x.push_back(coset_shift * g_lde.Pow(idx));
    return true;
}

HkdfCommitmentLayout HkdfCommitmentLayout_TESTONLY()
{
    return HkdfCommitmentLayout{COL_PSTATE, ROW_POSE_IN, ROW_POSE_OUT};
}

// ============================================================================
// SEED<->AUTHORITY BINDING (clause-1 half) — the in-circuit C_seed gadget over
// hkdf_air's b1 PRIVATE wallet-seed block (the extract-inner HMAC's seed block,
// M = wallet_seed || sha-pad). It CALLS the SHARED clause-independent gadget
// (cseedair::, extracted from ckd_air's clause-2 half) so C_seed is BYTE-IDENTICAL
// to clause-2's by construction; only the PER-CLAUSE live-wire binding (input_bound
// + length_tie, reading hkdf_air's OWN b1 COL_WIN at its OWN seed row) lives here.
// The top-level composition verifier checks C_seed(clause-1) == C_seed(clause-2).
// ADDITIVE: no existing hkdf_air column/constraint/boundary is touched (mirrors the
// chain-verifier decoupled-sub-trace + live-wire binding pattern; the same discipline as the
// ckd_air clause-2 touch this MIRRORS).
// ============================================================================
namespace {

// b1 seed landmark (VERIFIED against hkdf_air's ACTUAL trace layout, NOT assumed):
// BuildTrace writes WIN[j][b*ROWS+t] = W[t-j] at round row t (line ~1618-1622), so
// at block b==1 (the extract-inner SEED block, BuildWitnessPlan line ~450: M =
// wallet_seed || 0x80 || 0-pad || len64), round t==15, global row 1*ROWS+15 == 143
// the 17-entry window exposes ALL 16 message words at once — WIN[15-w] == message
// word M_w. M0.. carry the seed bytes (M_w == BE64(seed[8w..8w+7])); M15 == WIN[0]
// == (128+seed_len)*8 is b1's sha-pad LENGTH word (BuildWitnessPlan line ~455:
// WriteBE64(buf+120,(128+L)*8), and M[15]==ReadBE64(buf+120)). The 0x80/pad words
// (M_{>=ceil(seed_len/8)}) are never read by the gadget, so no sha-pad byte can leak
// into a seed lane. COL_WIN==578, HB==2, ROWS==128 are hkdf_air's own layout.
constexpr uint32_t CS_SEED_ROW = 1 * ROWS + 15;                // 143 (b1 round 15)

//! LIVE-WIRE input-binding: the C_seed seed lanes
//! (input[2..]) equal the ACTUAL b1 seed message words the extract-inner HMAC
//! consumes, read at CS_SEED_ROW — message word M_w == WIN[15-w] (2 half-limbs),
//! lane 2w == M_w high 32 == WIN[15-w].limb1, lane 2w+1 == M_w low 32 ==
//! WIN[15-w].limb0. Binds the WHOLE seed message words (bytes [0..8*floor(seed_len/8)));
//! a partial final word's byte-masked lane is the non-aligned/multi-block follow-up,
//! so this requires the bound whole-word lanes to cover ALL seed lanes (true for
//! word-aligned seeds such as the 16B TV1). NEVER reads the 0x80/pad/len words -> no
//! sha-pad byte in a lane. Identical live-wire discipline to ckd_air's clause-2 touch,
//! over hkdf_air's OWN COL_WIN/CS_SEED_ROW.
bool CseedInputBound(const TraceCols& trace, const std::vector<Fp>& input, uint32_t seed_len)
{
    const uint32_t nlanes = (seed_len + 3) / 4;
    const uint32_t wS = seed_len / 8;      // whole seed message words
    if (2u * wS != nlanes) return false;   // non-word-aligned: deferred (multi-block)
    if (input.size() != 2u + nlanes) return false;
    for (uint32_t w = 0; w < wS; ++w) {
        const uint32_t win = 15 - w;       // M_w == WIN[15-w] at CS_SEED_ROW
        const Fp hi = trace[COL_WIN + win * HB + 1][CS_SEED_ROW]; // M_w high 32 == lane 2w
        const Fp lo = trace[COL_WIN + win * HB + 0][CS_SEED_ROW]; // M_w low  32 == lane 2w+1
        if (input[2 + 2 * w]     != hi) return false;
        if (input[2 + 2 * w + 1] != lo) return false;
    }
    return true;
}

//! LENGTH TIE: the Fp(seed_len) lane (input[1]) is tied to b1's sha-pad LENGTH word
//! M15 == WIN[0] at CS_SEED_ROW == (128+seed_len)*8: assert 8*input[1] + 1024 == M15.
//! So the length C_seed absorbs is EXACTLY the length b1's sha-padding is CONSTRAINED
//! to (NOT a free length input) — a prover cannot use one length in b1 and another in
//! C_seed. (M15 fits in 32 bits for all in-scope seed lengths [16,111]; both half-limbs
//! read.) The +1024 == 128*8 is the HMAC key block that precedes the seed in b0.
bool CseedLengthTie(const TraceCols& trace, const std::vector<Fp>& input)
{
    if (input.size() < 2) return false;
    const Fp two32 = Fp(uint64_t(1) << 32);
    const Fp m15 = trace[COL_WIN + 0 * HB + 0][CS_SEED_ROW]
                 + two32 * trace[COL_WIN + 0 * HB + 1][CS_SEED_ROW];
    return (Fp(uint64_t(8)) * input[1] + Fp(uint64_t(1024))) == m15;
}

} // namespace

CseedB1Result SelfCheckCseedOverB1_TESTONLY(std::span<const unsigned char> wallet_seed,
                                            std::span<const unsigned char> leaf_context,
                                            std::span<const unsigned char> binding32)
{
    CseedB1Result out{};
    out.rows = N;
    out.columns = HKDF_NUM_COLUMNS;
    out.seed_len = static_cast<uint32_t>(wallet_seed.size());
    if (binding32.size() != 32) return out;

    // ---- Build the hkdf_air trace: the EXISTING prover path (ProveCore), unchanged. ----
    PublicPlan plan;
    if (!BuildPublicPlan(static_cast<uint32_t>(wallet_seed.size()), leaf_context, plan)) return out;
    WitnessPlan wp;
    if (!BuildWitnessPlan(wallet_seed, plan, wp)) return out;
    TraceCols trace, ctrl;
    if (!BuildTrace(wp, trace)) return out;
    BuildControls(plan, ctrl);
    const uint32_t num_boundary = NumBoundary(plan);
    std::vector<Fp> bc(num_boundary, Fp::Zero());
    std::vector<BoundaryPoint> boundary =
        BuildBoundary(plan, std::span<const unsigned char>(wp.cx, 32), bc);
    out.built = true;

    // (a) the hkdf_air derivation is STILL native-green (the C_seed sub-trace is a decoupled
    //     block bound to the live b1 wires; no existing constraint changed).
    out.sha_check_passed = CheckTrace(trace, ctrl, boundary);

    // (b) assemble the C_seed input over the LIVE seed and build the SHARED sponge
    //     sub-trace (cseedair:: — the byte-identical gadget both clauses call).
    const std::vector<Fp> input = cseedair::CseedAssembleInput(wallet_seed);
    out.num_input_elems = static_cast<uint32_t>(input.size());
    std::vector<std::vector<Fp>> sub;
    uint32_t nblk = 0;
    unsigned char cseed[32];
    if (cseedair::CseedBuildSubTrace(input, sub, nblk, cseed)) {
        out.num_blocks = nblk;
        std::copy(cseed, cseed + 32, out.cseed.begin());
        out.rounds_ok = cseedair::CseedRoundsHold(sub, nblk, input);
        out.output_bound = cseedair::CseedOutputBound(sub, nblk, cseed);
        out.input_bound = CseedInputBound(trace, input, out.seed_len); // hkdf b1 live-wire
        out.length_tie = CseedLengthTie(trace, input);                 // hkdf b1 length word
        // ground truth: journal C_seed == ComputeCseed(wallet_seed) (== bf9f6543.. TV1).
        // Same seed + same shared gadget as clause-2 => same value: that identity is the
        // whole point of the anti-splice binding.
        unsigned char ref[32];
        QSAVE::seedproof::ComputeCseed(wallet_seed, ref);
        out.cseed_matches_ref = (std::memcmp(cseed, ref, 32) == 0);
    }

    for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    for (auto& col : sub) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    return out;
}

bool CseedWrongSeedRejected_TESTONLY(std::span<const unsigned char> wallet_seed,
                                     std::span<const unsigned char> leaf_context,
                                     std::span<const unsigned char> binding32,
                                     std::span<const unsigned char> wrong_seed)
{
    if (binding32.size() != 32) return false;
    if (wrong_seed.size() != wallet_seed.size()) return false; // same length -> lanes are the discriminator
    PublicPlan plan;
    if (!BuildPublicPlan(static_cast<uint32_t>(wallet_seed.size()), leaf_context, plan)) return false;
    WitnessPlan wp;
    if (!BuildWitnessPlan(wallet_seed, plan, wp)) return false;
    TraceCols trace;
    if (!BuildTrace(wp, trace)) return false;

    // A C_seed input over a WRONG seed that is INTERNALLY consistent (its own sub-trace
    // + PoseidonHash cross-lock pass), the "free/auxiliary parallel input" attack. The
    // LIVE-WIRE binding to the b1 seed message words must catch it (length tie holds,
    // because the wrong seed has the SAME length — the seed lanes are the discriminator).
    const std::vector<Fp> wrong_input = cseedair::CseedAssembleInput(wrong_seed);
    std::vector<std::vector<Fp>> sub;
    uint32_t nblk = 0;
    unsigned char cseed[32];
    const bool self_consistent = cseedair::CseedBuildSubTrace(wrong_input, sub, nblk, cseed);
    const bool length_ok = CseedLengthTie(trace, wrong_input);
    const bool seed_rejects = !CseedInputBound(trace, wrong_input, static_cast<uint32_t>(wallet_seed.size()));
    for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    for (auto& col : sub) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    return self_consistent && length_ok && seed_rejects;
}

bool CseedPadLeakCaught_TESTONLY()
{
    using stark::PoseidonHash;

    // (a) TV1 (16B, word-aligned): the CORRECT 4-lane input hashes to bf9f6543..; a
    //     5th lane sourced from b1's 0x80 sha-pad word (M2 high limb == 0x80000000)
    //     makes C_seed DIVERGE. Catches a pad word leaking in as an extra seed lane.
    unsigned char tv1[16];
    for (int i = 0; i < 16; ++i) tv1[i] = static_cast<unsigned char>(i);
    const std::vector<Fp> correct = cseedair::CseedAssembleInput(std::span<const unsigned char>(tv1, 16));
    const std::array<Fp, 4> hc = PoseidonHash(correct.data(), correct.size());
    unsigned char cc[32];
    for (int i = 0; i < 4; ++i) hc[i].Serialize(cc + 8 * i);
    unsigned char ref[32];
    QSAVE::seedproof::ComputeCseed(std::span<const unsigned char>(tv1, 16), ref);
    const bool correct_locks = (std::memcmp(cc, ref, 32) == 0); // == bf9f6543..

    std::vector<Fp> leaked = correct;
    leaked.push_back(Fp(static_cast<uint64_t>(0x80000000u))); // b1's 0x80 sha-pad word high limb
    const std::array<Fp, 4> hl = PoseidonHash(leaked.data(), leaked.size());
    bool a_caught = false;
    for (int i = 0; i < 4; ++i) if (hl[i] != hc[i]) a_caught = true;

    // (b) a NON-word-aligned seed (seed_len % 4 == 1 -> the final lane holds exactly 1
    //     seed byte): the CORRECT final lane zero-pads its low bytes (high byte == the
    //     seed's last byte) and matches ComputeCseed; a 0x80-CONTAMINATED final lane
    //     (b1 byte[seed_len] = 0x80 copied into the lane's second byte) does NOT.
    unsigned char s17[17];
    for (int i = 0; i < 17; ++i) s17[i] = static_cast<unsigned char>(i);
    const std::vector<Fp> ci = cseedair::CseedAssembleInput(std::span<const unsigned char>(s17, 17));
    const bool lane_shape = (ci.back() == Fp(static_cast<uint64_t>(static_cast<uint32_t>(s17[16]) << 24)));
    unsigned char r17[32];
    QSAVE::seedproof::ComputeCseed(std::span<const unsigned char>(s17, 17), r17);
    const std::array<Fp, 4> hci = PoseidonHash(ci.data(), ci.size());
    unsigned char cci[32];
    for (int i = 0; i < 4; ++i) hci[i].Serialize(cci + 8 * i);
    const bool correct17 = (std::memcmp(cci, r17, 32) == 0);
    std::vector<Fp> contam = ci;
    contam.back() = Fp(static_cast<uint64_t>((static_cast<uint32_t>(s17[16]) << 24) | (0x80u << 16)));
    const std::array<Fp, 4> hcon = PoseidonHash(contam.data(), contam.size());
    unsigned char ccon[32];
    for (int i = 0; i < 4; ++i) hcon[i].Serialize(ccon + 8 * i);
    const bool b_caught = (std::memcmp(ccon, r17, 32) != 0);

    return correct_locks && a_caught && lane_shape && correct17 && b_caught;
}

} // namespace QSAVE::seedproof::hkdfair
