// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE: private-witness BIP32 MASTER NODE derivation AIR, prover +
// verifier in the STK2 machinery. See ckd_air.h for the AIR, trace layout and
// honest-scope note.
//
// RELATION TO hkdf_air: the master node I = HMAC-SHA512("Bitcoin seed",
// seed) is SHA-512(opad-key || SHA-512(ipad-key || seed)) — structurally the
// extract half of an HKDF. The b0..b3 SHA-512 core, the private WIN sliding
// window, the committed HIN/HOUT chaining, the single MBUSA identity bus
// (b1.Hout -> b3's first 8 message words), the last-round a'/e' range binding,
// trace blinding, gap-cell zeroing and mask keying are
// byte-for-byte the same discipline as hkdf_air's extract half, with the key
// changed to "Bitcoin seed" and the expand half / info block / MBUSB / fp4
// lanes / Poseidon commitment dropped. The Merkle/FRI/DEEP/reader helpers are
// deliberate LOCAL COPIES (lane discipline: each proof format carries its own,
// so no frozen file is modified). NEW here: the standalone mod-n master-validity
// gadget on b3's cross-section gap.

#include <test/util/qsave_ckd_air.h>

#include <test/util/qsave_cseed.h>
#include <test/util/qsave_cseed_air.h>
#include <consensus/qsave/seedproof/ec_complete_air.h>
#include <consensus/qsave/seedproof/statement.h>
#include <consensus/qsave/stark/merkle.h>
#include <consensus/qsave/stark/ntt.h>
#include <consensus/qsave/stark/poseidon.h>
#include <consensus/qsave/stark/transcript.h>

#include <crypto/hmac_sha512.h>
#include <crypto/sha512.h>

#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <functional>
#include <thread>
#include <vector>

namespace QSAVE::seedproof::ckdair {

using stark::Fp;
using stark::FiatShamirChannel;
using stark::FriQueryLayer;
using stark::MerklePath;
using stark::MerkleTree;
using stark::PoseidonHash;
using stark::PoseidonMerkleHash;
using stark::QueryProof;

namespace {

constexpr char TRANSCRIPT_TAG[] = "QSAVE/v1/ckd-air-a4a-master-transcript";
constexpr size_t CKD_MAX_PROOF_BYTES = 1u << 24;

// Fixed SHA-512 shape.
constexpr uint32_t WB = 64;      // word bits
constexpr uint32_t HB = 2;       // 32-bit half-limbs per word
constexpr uint32_t ROUNDS = 80;  // compression rounds
constexpr uint32_t ROWS = 128;   // rows per block
constexpr uint32_t NBLOCKS = 8;  // master HMAC (b0..b3) + CKD HMAC (b4..b7)
constexpr uint32_t N = CKD_TRACE_LENGTH; // 1024 = NBLOCKS * ROWS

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
// --- composition columns ---
constexpr uint32_t COL_WIN = 578;        // 17 window entries x 2 limbs = 34
constexpr uint32_t COL_HBUS = 612;       // 8 words x 2 = 16 (block Hin bus)
constexpr uint32_t COL_HOUT = 628;       // 8 words x 2 = 16 (feed-forward bus)
constexpr uint32_t COL_FFC = 644;        // 8 words x 2 = 16 (FF carry bits)
constexpr uint32_t COL_MBUSA = 660;      // 8 words x 2 = 16 (identity message bus)
// --- mod-n master-validity columns (new in the master-node derivation) ---
constexpr uint32_t COL_ILCR = 676;       // 8 limbs x 16 base-4 crumbs = 128 (I_L crumbs)
constexpr uint32_t COL_NDIFF = 804;      // 8 borrow-subtraction diff limbs
constexpr uint32_t COL_NDCR = 812;       // 8 x 16 base-4 crumbs of the diff limbs = 128
constexpr uint32_t COL_NBOR = 940;       // 8 borrow bits
constexpr uint32_t COL_NINV = 948;       // 8 nonzero-inverse lanes (only [0] carries S^-1)
constexpr uint32_t MODN_SPAN = 280;      // ILCR..NINV, contiguous
constexpr uint32_t A4A_NUM_COLUMNS = 956; // the master-node committed set ends here
static_assert(COL_NINV + 8 == A4A_NUM_COLUMNS);
static_assert(COL_ILCR + MODN_SPAN == A4A_NUM_COLUMNS);
// --- hardened CKD columns (appended after the master-node set) ---
constexpr uint32_t COL_KPAR = 956;       // 4 words x 2 limbs = 8 (private master I_L = k_par)
constexpr uint32_t COL_CPAR = 964;       // 4 words x 2 limbs = 8 (private master I_R = c_par)
constexpr uint32_t COL_LO8 = 972;        // 4 low-byte witnesses (b5 byte-shift)
constexpr uint32_t COL_LO8CR = 976;      // 4 x 4 base-4 crumbs = 16 (lo8 range-check)
constexpr uint32_t A4B1_NUM_COLUMNS = 992; // the master-node + hardened-CKD committed set ends here
static_assert(COL_LO8CR + 16 == A4B1_NUM_COLUMNS);
// --- add-with-reduce columns (child key k_i = (I_L' + k_par) mod n) ---
// All active only on ROW_CHILD (b7 gap, row 976), zeroed elsewhere by selNotModN.
// Limb index k = 0 is MSB .. 7 is LSB (the SECP_N convention); carries/borrows
// flow LSB(k=7) -> MSB(k=0); the [0] carry/borrow is the out-of-MSB bit.
constexpr uint32_t COL_C2_SUM = 992;     // s = I_L' + k_par, 8 limbs
constexpr uint32_t COL_C2_SUMCR = 1000;  // s crumbs 8 x 16 (canonicity)
constexpr uint32_t COL_C2_SCAR = 1128;   // add carry bits, [0] = c_out (top carry)
constexpr uint32_t COL_C2_GE = 1136;     // ge = (s >= n), boolean (1 col)
constexpr uint32_t COL_C2_SDIF = 1137;   // s - n diff limbs (the compare)
constexpr uint32_t COL_C2_SDCR = 1145;   // s - n diff crumbs 8 x 16
constexpr uint32_t COL_C2_SBOR = 1273;   // s - n borrow bits, [0] = b_msb
constexpr uint32_t COL_C2_KI = 1281;     // k_i = s - ge*n, 8 limbs (validated by mod-n)
constexpr uint32_t COL_C2_KBOR = 1289;   // reduce borrow bits, [0] tied == c_out
constexpr uint32_t COL_C2_ILDF = 1297;   // I_L' - n diff limbs (the derivation gate)
constexpr uint32_t COL_C2_ILDCR = 1305;  // I_L' - n diff crumbs 8 x 16
constexpr uint32_t COL_C2_ILBOR = 1433;  // I_L' - n borrow bits, [0] pinned == 1
constexpr uint32_t C2_SPAN = 449;        // COL_C2_SUM .. COL_C2_ILBOR+8
static_assert(COL_C2_ILBOR + 8 == CKD_NUM_COLUMNS);
static_assert(COL_C2_SUM + C2_SPAN == CKD_NUM_COLUMNS);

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
constexpr uint32_t CT_SELCONSA = 19;
constexpr uint32_t CT_SELCONSSHIFTA = 20;
constexpr uint32_t CT_SELHOLDA = 21;
// Gap-cell zeroing selectors.
constexpr uint32_t CT_SELGAPBANK01 = 22; // gap rows EXCEPT row 80 (banks 0/1 host a'/e' only at row 80)
constexpr uint32_t CT_SELGAPBANK6 = 23;  // gap rows EXCEPT decomposition rows (bank 6 hosts the fronted word)
// mod-n gadget selectors.
constexpr uint32_t CT_SELMODN = 24;      // exactly the mod-n row (b3 gap row 80)
constexpr uint32_t CT_SELNOTMODN = 25;   // every other row (zeroes the mod-n columns)
// --- hardened CKD selectors ---
constexpr uint32_t CT_SELREGZERO = 26;   // rows <= 463: KPAR/CPAR pinned 0
constexpr uint32_t CT_SELREGANCHOR = 27; // row 464: KPAR/CPAR <- b3.Hout words
constexpr uint32_t CT_SELREGHOLD = 28;   // rows 464..N-2: KPAR/CPAR hold forward
constexpr uint32_t CT_SELCHAIN = 29;     // b4->b5, b6->b7 private Hin chaining
constexpr uint32_t CT_SELCHAINRANGE = 30;// chained-Hin d/h canonicity (b5/b7 row 0)
constexpr uint32_t CT_SELCPAR0 = 31;     // key-load rows: bank6 == CPAR word j
constexpr uint32_t CT_SELCPAR1 = 32;
constexpr uint32_t CT_SELCPAR2 = 33;
constexpr uint32_t CT_SELCPAR3 = 34;
constexpr uint32_t CT_SELIPADKEY = 35;   // b4 rows 0..3: WIN[0] = CPAR ^ 0x36
constexpr uint32_t CT_SELOPADKEY = 36;   // b6 rows 0..3: WIN[0] = CPAR ^ 0x5c
constexpr uint32_t CT_SELBSHIFT = 37;    // b5 row 4 (row 644): the byte-shift gadget
constexpr uint32_t CT_SELNOTBSHIFT = 38; // every other row (zeroes LO8/LO8CR)
constexpr uint32_t CT_INDEXVAL = 39;     // public hardened index as a field value (byte-shift M4)
constexpr uint32_t NUM_CTRL = 40;

// Global row landmarks.
constexpr uint32_t ROW_MASTER = 3 * ROWS + 80;  // 464: b3.Hout (master) held bus;
                                                // KPAR/CPAR anchor.
constexpr uint32_t ROW_CHILD = 7 * ROWS + 80;   // 976: b7.Hout = I' held bus; the
                                                // I_R' pin, the add-with-reduce
                                                // and the REPOINTED mod-n gadget (now
                                                // validating the child key k_i) sit here.
constexpr uint32_t ROW_CHAIN_B4 = 4 * ROWS + 127; // 639: b4 -> b5 Hin chain
constexpr uint32_t ROW_CHAIN_B6 = 6 * ROWS + 127; // 895: b6 -> b7 Hin chain
constexpr uint32_t ROW_BSHIFT = 5 * ROWS + 4;     // 644: b5 round 4, the byte-shift row
constexpr uint32_t CKD_HARD_INDEX = 0x80000000u;  // the hardened child index of the CKD HMAC

constexpr uint64_t XPAD_I = 0x3636363636363636ULL; // HMAC ipad word
constexpr uint64_t XPAD_O = 0x5c5c5c5c5c5c5c5cULL; // HMAC opad word

// secp256k1 group order n, as 8 big-endian 32-bit limbs (n[0] = MSB).
constexpr uint32_t SECP_N[8] = {0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFEu,
                                0xBAAEDCE6u, 0xAF48A03Bu, 0xBFD25E8Cu, 0xD0364141u};

// The 12-byte BIP32 master HMAC key.
constexpr const char* MASTER_KEY = "Bitcoin seed";
constexpr uint32_t MASTER_KEY_LEN = 12;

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
// Powers of two / four as field elements.
// ============================================================================
struct PowTab {
    Fp p2[64];
    Fp p4[16]; // 4^j = 2^(2j), the base-4 crumb weights
    Fp two32;
    PowTab()
    {
        Fp f = Fp::One();
        for (int i = 0; i < 64; ++i) { p2[i] = f; f = f + f; }
        for (int j = 0; j < 16; ++j) p4[j] = p2[2 * j];
        two32 = p2[32];
    }
};
const PowTab& Pows()
{
    static const PowTab t;
    return t;
}

// ============================================================================
// Out-of-circuit reference: SHA-512 schedule + compression.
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
// mod-n master-validity witness — shared by the trace builder and the native
// ModNCheck_TESTONLY, so the isolated arithmetic and the in-circuit columns are
// filled by exactly the same borrow-subtraction and nonzero logic.
// ============================================================================

struct ModNWitness {
    uint32_t a[8];    // I_L as 8 big-endian 32-bit limbs (a[0] = MSB)
    uint32_t diff[8]; // borrow-subtraction diff limbs (each < 2^32)
    uint8_t bor[8];   // borrow bits (bor[k] = borrow out of limb k); bor[0] = MSB borrow
    Fp sinv;          // (sum_k a[k])^-1, or 0 when the sum is 0
    bool lt_n;        // bor[0] == 1  <=>  parse256(I_L) < n
    bool nonzero;     // sum_k a[k] != 0  <=>  I_L != 0
};

void ComputeModNWitness(const uint32_t a[8], ModNWitness& w)
{
    for (int k = 0; k < 8; ++k) w.a[k] = a[k];
    uint64_t bin = 0;
    for (int k = 7; k >= 0; --k) {
        const int64_t d = static_cast<int64_t>(a[k]) - static_cast<int64_t>(SECP_N[k]) - static_cast<int64_t>(bin);
        const uint8_t bout = (d < 0) ? 1u : 0u;
        w.diff[k] = static_cast<uint32_t>(d + (bout ? (int64_t{1} << 32) : 0));
        w.bor[k] = bout;
        bin = bout;
    }
    w.lt_n = (w.bor[0] == 1);
    uint64_t sum = 0;
    for (int k = 0; k < 8; ++k) sum += a[k]; // < 2^35, never wraps the field
    w.nonzero = (sum != 0);
    w.sinv = (sum == 0) ? Fp::Zero() : Fp(sum).Inv();
}

// ============================================================================
// add-with-reduce witness — the child key k_i = (I_L' + k_par) mod n.
// Shared by the trace builder so every committed add-with-reduce cell is filled by exactly
// the constraint arithmetic. Limbs MSB-first (k=0..7); carries/borrows LSB->MSB.
// ============================================================================

struct ReduceWitness {
    uint32_t ilp[8];  // I_L' limbs (MSB-first)
    uint32_t kpar[8]; // k_par (master I_L) limbs (MSB-first)
    uint32_t s[8];    // sum limbs (low 256 bits of I_L' + k_par)
    uint8_t scar[8];  // add carry bits; scar[0] = c_out (257th sum bit)
    uint32_t sdif[8]; // (s - n) diff limbs
    uint8_t sbor[8];  // (s - n) borrow bits; sbor[0] = b_msb
    uint8_t ge;       // s >= n
    uint32_t ki[8];   // k_i = s - ge*n limbs
    uint8_t kbor[8];  // reduce borrow bits; kbor[0] == scar[0]
    uint32_t ildf[8]; // (I_L' - n) diff limbs
    uint8_t ilbor[8]; // (I_L' - n) borrow bits; ilbor[0] == 1 <=> I_L' < n
};

void ComputeReduceWitness(const uint32_t ilp[8], const uint32_t kpar[8], ReduceWitness& w)
{
    for (int k = 0; k < 8; ++k) { w.ilp[k] = ilp[k]; w.kpar[k] = kpar[k]; }
    // add s = I_L' + k_par (LSB->MSB)
    uint64_t cin = 0;
    for (int k = 7; k >= 0; --k) {
        const uint64_t sum = static_cast<uint64_t>(ilp[k]) + kpar[k] + cin;
        w.s[k] = static_cast<uint32_t>(sum & 0xFFFFFFFFu);
        w.scar[k] = static_cast<uint8_t>(sum >> 32); // 0 or 1
        cin = w.scar[k];
    }
    const uint8_t c_out = w.scar[0];
    // compare s vs n (borrow) -> b_msb, ge
    uint64_t bin = 0;
    for (int k = 7; k >= 0; --k) {
        const int64_t d = static_cast<int64_t>(w.s[k]) - static_cast<int64_t>(SECP_N[k]) - static_cast<int64_t>(bin);
        const uint8_t bout = (d < 0) ? 1u : 0u;
        w.sdif[k] = static_cast<uint32_t>(d + (bout ? (int64_t{1} << 32) : 0));
        w.sbor[k] = bout;
        bin = bout;
    }
    const uint8_t b_msb = w.sbor[0];
    w.ge = static_cast<uint8_t>(c_out | (c_out ? 0 : (b_msb ? 0 : 1))); // c_out + (1-c_out)(1-b_msb)
    // reduce k_i = s - ge*n (LSB->MSB)
    bin = 0;
    for (int k = 7; k >= 0; --k) {
        const int64_t gn = w.ge ? static_cast<int64_t>(SECP_N[k]) : 0;
        const int64_t d = static_cast<int64_t>(w.s[k]) - gn - static_cast<int64_t>(bin);
        const uint8_t bout = (d < 0) ? 1u : 0u;
        w.ki[k] = static_cast<uint32_t>(d + (bout ? (int64_t{1} << 32) : 0));
        w.kbor[k] = bout;
        bin = bout;
    }
    // I_L' < n gate (borrow)
    bin = 0;
    for (int k = 7; k >= 0; --k) {
        const int64_t d = static_cast<int64_t>(ilp[k]) - static_cast<int64_t>(SECP_N[k]) - static_cast<int64_t>(bin);
        const uint8_t bout = (d < 0) ? 1u : 0u;
        w.ildf[k] = static_cast<uint32_t>(d + (bout ? (int64_t{1} << 32) : 0));
        w.ilbor[k] = bout;
        bin = bout;
    }
}

// ============================================================================
// The public plan — everything the VERIFIER derives from the journal
// (seed_len): which message words are public and their values, the public Hin
// pins and the public fs pins of the two key blocks, and the mixed-word padding
// pins. Shared by prover and verifier so the control columns and boundary sets
// are byte-identical on both sides.
// ============================================================================

struct PublicPlan {
    uint32_t seed_len{0};
    uint32_t index{CKD_HARD_INDEX}; //!< public hardened child index (byte-shift M4)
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

bool BuildPublicPlan(uint32_t seed_len, uint32_t index, PublicPlan& p)
{
    if (seed_len < CKD_MIN_SEED_LEN || seed_len > CKD_MAX_SEED_LEN) return false;
    if ((index & 0x80000000u) == 0) return false; // hardened index only
    p.seed_len = seed_len;
    p.index = index;

    // b0 / b2: the HMAC key blocks — key = "Bitcoin seed", fully public.
    unsigned char k0[128] = {0};
    std::memcpy(k0, MASTER_KEY, MASTER_KEY_LEN);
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

    // b3: 64-byte inner digest (private, bus-fed) || 0x80 || zeros || len 1536.
    for (uint32_t w = 8; w < 16; ++w) {
        p.wpub[3][w] = true;
        if (w == 8) p.wval[3][w] = 0x80ULL << 56;
        else if (w == 15) p.wval[3][w] = 1536;
        else p.wval[3][w] = 0;
    }

    // ===== hardened CKD HMAC(c_par, 0x00||k_par||index) =====
    // b4 / b6: the CKD ipad/opad key block. Key = c_par (32B = 4 words) zero-
    // padded to 128B, XOR pad. Words 0..3 = c_par^pad are PRIVATE (CPAR-sourced,
    // pinned by the key-load gadget); words 4..15 = pad are PUBLIC. Hin = IV.
    // Their compressions are NOT public (they depend on the private c_par), so no
    // fs pin and no chained-Hin pin for b5/b7 (those chain privately).
    for (uint32_t w = 4; w < 16; ++w) {
        p.wpub[4][w] = true; p.wval[4][w] = XPAD_I;
        p.wpub[6][w] = true; p.wval[6][w] = XPAD_O;
    }
    p.has_hin_pin[4] = true;
    p.has_hin_pin[6] = true;
    for (int i = 0; i < 8; ++i) { p.hin_pin[4][i] = IV512[i]; p.hin_pin[6][i] = IV512[i]; }

    // b5: the CKD data block 0x00||k_par||index (37B) || 0x80 || zeros || len 1320.
    // Words 0..4 are PRIVATE (byte-shift-bound to KPAR + the hardened index);
    // words 5..14 = 0 and word 15 = (128+37)*8 = 1320 are PUBLIC. Hin = b4.Hout
    // (private chain).
    for (uint32_t w = 5; w < 16; ++w) {
        p.wpub[5][w] = true;
        p.wval[5][w] = (w == 15) ? static_cast<uint64_t>((128 + 37) * 8) : 0;
    }

    // b7: 64-byte inner digest (private, bus-fed) || 0x80 || zeros || len 1536.
    for (uint32_t w = 8; w < 16; ++w) {
        p.wpub[7][w] = true;
        if (w == 8) p.wval[7][w] = 0x80ULL << 56;
        else if (w == 15) p.wval[7][w] = 1536;
        else p.wval[7][w] = 0;
    }
    return true;
}

// ============================================================================
// The witness plan — prover-only. Runs the derivation natively (the same 2
// compressions the trace proves), cross-checked against statement.cpp's
// CHMAC_SHA512-based master + DeriveBip32Path validity ground truth.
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
    unsigned char il[32];  // master private key (I_L = k_par) — PRIVATE now
    unsigned char ir[32];  // master chain code (I_R = c_par) — PRIVATE now
    unsigned char ilp[32]; // CKD intermediate I_L' (HMAC-left, pre-add) — PRIVATE
    unsigned char irp[32]; // child chain code I_R' — journal
    unsigned char ki[32];  // child private key k_i = (I_L'+k_par) mod n — journal
    uint32_t index{CKD_HARD_INDEX}; // the hardened child index
    ~WitnessPlan()
    {
        memory_cleanse(blk, sizeof(blk));
        memory_cleanse(il, sizeof(il));
        memory_cleanse(ir, sizeof(ir));
        memory_cleanse(ilp, sizeof(ilp));
        memory_cleanse(ki, sizeof(ki));
    }
};

void RunBlock(BlockData& b)
{
    ExpandSchedule(b.M, b.W);
    Compress(b.Hin, b.W, b.Hout, b.fs);
}

bool BuildWitnessPlan(std::span<const unsigned char> seed, const PublicPlan& p, WitnessPlan& w,
                      uint32_t index = CKD_HARD_INDEX)
{
    const uint32_t L = p.seed_len;
    if (seed.size() != L) return false;
    w.index = index;

    // b0: inner ipad key block (public).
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
    RunBlock(w.blk[1]); // b1.Hout = inner HMAC digest

    // b2: outer opad key block (public).
    for (uint32_t j = 0; j < 16; ++j) w.blk[2].M[j] = p.wval[2][j];
    for (int i = 0; i < 8; ++i) w.blk[2].Hin[i] = IV512[i];
    RunBlock(w.blk[2]);

    // b3: outer digest block (words 0..7 = b1.Hout, the inner digest).
    for (uint32_t j = 0; j < 8; ++j) w.blk[3].M[j] = w.blk[1].Hout[j];
    for (uint32_t j = 8; j < 16; ++j) w.blk[3].M[j] = p.wval[3][j];
    for (int i = 0; i < 8; ++i) w.blk[3].Hin[i] = w.blk[2].Hout[i];
    RunBlock(w.blk[3]); // b3.Hout = I = I_L || I_R

    for (int m = 0; m < 4; ++m) WriteBE64(w.il + 8 * m, w.blk[3].Hout[m]);
    for (int m = 0; m < 4; ++m) WriteBE64(w.ir + 8 * m, w.blk[3].Hout[4 + m]);

    // ===== hardened CKD HMAC(c_par, 0x00||k_par||index) =====
    // c_par = master I_R (w.ir), k_par = master I_L (w.il).
    // b4: CKD ipad key block — words 0..3 = c_par^ipad, 4..15 = ipad. Hin = IV.
    for (uint32_t j = 0; j < 4; ++j) w.blk[4].M[j] = ReadBE64(w.ir + 8 * j) ^ XPAD_I;
    for (uint32_t j = 4; j < 16; ++j) w.blk[4].M[j] = p.wval[4][j];
    for (int i = 0; i < 8; ++i) w.blk[4].Hin[i] = IV512[i];
    RunBlock(w.blk[4]);

    // b5: CKD data block — 0x00||k_par||index (37B) || 0x80 || zeros || len 1320.
    // Hin = b4.Hout (private chain).
    {
        unsigned char buf[128] = {0};
        buf[0] = 0x00;
        std::memcpy(buf + 1, w.il, 32); // k_par
        buf[33] = static_cast<unsigned char>(index >> 24);
        buf[34] = static_cast<unsigned char>(index >> 16);
        buf[35] = static_cast<unsigned char>(index >> 8);
        buf[36] = static_cast<unsigned char>(index);
        buf[37] = 0x80;
        WriteBE64(buf + 120, static_cast<uint64_t>(128 + 37) * 8); // 1320
        for (uint32_t j = 0; j < 16; ++j) w.blk[5].M[j] = ReadBE64(buf + 8 * j);
        memory_cleanse(buf, sizeof(buf));
    }
    for (int i = 0; i < 8; ++i) w.blk[5].Hin[i] = w.blk[4].Hout[i];
    RunBlock(w.blk[5]); // b5.Hout = CKD inner HMAC digest

    // b6: CKD opad key block — words 0..3 = c_par^opad, 4..15 = opad. Hin = IV.
    for (uint32_t j = 0; j < 4; ++j) w.blk[6].M[j] = ReadBE64(w.ir + 8 * j) ^ XPAD_O;
    for (uint32_t j = 4; j < 16; ++j) w.blk[6].M[j] = p.wval[6][j];
    for (int i = 0; i < 8; ++i) w.blk[6].Hin[i] = IV512[i];
    RunBlock(w.blk[6]);

    // b7: CKD outer digest block — words 0..7 = b5.Hout, 8..15 = pad. Hin = b6.Hout.
    for (uint32_t j = 0; j < 8; ++j) w.blk[7].M[j] = w.blk[5].Hout[j];
    for (uint32_t j = 8; j < 16; ++j) w.blk[7].M[j] = p.wval[7][j];
    for (int i = 0; i < 8; ++i) w.blk[7].Hin[i] = w.blk[6].Hout[i];
    RunBlock(w.blk[7]); // b7.Hout = I' = I_L' || I_R'

    for (int m = 0; m < 4; ++m) WriteBE64(w.ilp + 8 * m, w.blk[7].Hout[m]);
    for (int m = 0; m < 4; ++m) WriteBE64(w.irp + 8 * m, w.blk[7].Hout[4 + m]);

    // Fail-closed cross-checks against the plan.
    for (uint32_t b = 0; b < NBLOCKS; ++b)
        for (uint32_t j = 0; j < 16; ++j)
            if (p.wpub[b][j] && w.blk[b].M[j] != p.wval[b][j]) return false;
    for (uint32_t b = 0; b < NBLOCKS; ++b) {
        if (p.has_hin_pin[b])
            for (int i = 0; i < 8; ++i) if (w.blk[b].Hin[i] != p.hin_pin[b][i]) return false;
        if (p.has_fs_pin[b])
            for (int i = 0; i < 8; ++i) if (w.blk[b].fs[i] != p.fs_pin[b][i]) return false;
    }

    // Independent native cross-check: the raw HMAC-SHA512("Bitcoin seed", seed).
    {
        unsigned char native[64];
        CHMAC_SHA512{reinterpret_cast<const unsigned char*>(MASTER_KEY), MASTER_KEY_LEN}
            .Write(seed.data(), seed.size())
            .Finalize(native);
        const bool same = std::memcmp(native, w.il, 32) == 0 && std::memcmp(native + 32, w.ir, 32) == 0;
        memory_cleanse(native, sizeof(native));
        if (!same) return false;
    }

    // Ground-truth master + validity (statement.cpp -> CHMAC_SHA512 + libsecp).
    // DeriveBip32Path with an EMPTY path returns the master node and enforces the
    // reference InvalidMaster rule (I_L < n and I_L != 0) via ec_seckey_verify.
    {
        Bip32Node node;
        const bool ok = DeriveBip32Path(seed, std::span<const PathElement>{}, node);
        const bool match = ok && std::memcmp(node.private_key, w.il, 32) == 0 &&
                           std::memcmp(node.chain_code, w.ir, 32) == 0;
        memory_cleanse(&node, sizeof(node));
        if (!match) return false; // invalid master (>= n or 0) or derivation mismatch
    }

    // ===== hardened CKD cross-checks (the I_L' lock correction) =====
    // (a) INDEPENDENT oracle: I' = HMAC-SHA512(c_par, 0x00||k_par||ser32(index))
    //     recomputed by crypto/hmac_sha512 (never the trace builder / self-oracle).
    {
        unsigned char msg[37];
        msg[0] = 0x00;
        std::memcpy(msg + 1, w.il, 32); // k_par
        msg[33] = static_cast<unsigned char>(index >> 24);
        msg[34] = static_cast<unsigned char>(index >> 16);
        msg[35] = static_cast<unsigned char>(index >> 8);
        msg[36] = static_cast<unsigned char>(index);
        unsigned char native[64];
        CHMAC_SHA512{w.ir, 32}.Write(msg, sizeof(msg)).Finalize(native);
        const bool same = std::memcmp(native, w.ilp, 32) == 0 && std::memcmp(native + 32, w.irp, 32) == 0;
        memory_cleanse(msg, sizeof(msg));
        memory_cleanse(native, sizeof(native));
        if (!same) return false;
    }
    // (b) add-with-reduce: k_i = (parse256(I_L') + k_par) mod n, computed by
    //     the SAME borrow/carry logic the trace proves.
    {
        uint32_t ilp_l[8], kp_l[8];
        for (uint32_t k = 0; k < 8; ++k) {
            const uint64_t wi = ReadBE64(w.ilp + 8 * (k / 2));
            const uint64_t wk = ReadBE64(w.il + 8 * (k / 2));
            ilp_l[k] = (k % 2 == 0) ? static_cast<uint32_t>(wi >> 32) : static_cast<uint32_t>(wi & 0xFFFFFFFFu);
            kp_l[k]  = (k % 2 == 0) ? static_cast<uint32_t>(wk >> 32) : static_cast<uint32_t>(wk & 0xFFFFFFFFu);
        }
        ReduceWitness rw;
        ComputeReduceWitness(ilp_l, kp_l, rw);
        for (uint32_t k = 0; k < 8; ++k) {
            w.ki[4 * k + 0] = static_cast<unsigned char>(rw.ki[k] >> 24);
            w.ki[4 * k + 1] = static_cast<unsigned char>(rw.ki[k] >> 16);
            w.ki[4 * k + 2] = static_cast<unsigned char>(rw.ki[k] >> 8);
            w.ki[4 * k + 3] = static_cast<unsigned char>(rw.ki[k]);
        }
    }
    // (c) GROUND TRUTH: statement.cpp's DeriveBip32Path at [{index,hardened}]
    //     exposes chain_code == I_R' AND private_key == the POST-add child == k_i
    //     (libsecp's ec_seckey_tweak_add; fails closed on the invalid-child rule).
    {
        PathElement elem{index & 0x7fffffffu, (index & 0x80000000u) != 0};
        Bip32Node node;
        const bool ok = DeriveBip32Path(seed, std::span<const PathElement>(&elem, 1), node);
        const bool match = ok && std::memcmp(node.chain_code, w.irp, 32) == 0 &&
                           std::memcmp(node.private_key, w.ki, 32) == 0;
        memory_cleanse(&node, sizeof(node));
        if (!match) return false;
    }
    return true;
}

// ============================================================================
// Row classification + public control columns.
// ============================================================================

inline bool IsDecompRow(uint32_t b, uint32_t t)
{
    // b1 gap: b1.Hout -> b3 (master outer msg). b5 gap: b5.Hout -> b7 (CKD outer).
    return (b == 1 || b == 5) && t >= 80 && t <= 87;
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
            // HOUT shifts on the digest-bus gaps (b1->b3 and b5->b7); b3/b7 hold.
            const bool shift_hout = ((b == 1 || b == 5) && t >= 80 && t <= 86);
            if (shift_hout) ctrl[CT_SELHOUTSHIFT][r] = Fp::One();
            else if (t >= 79 && t <= 126) ctrl[CT_SELHOUTHOLD][r] = Fp::One();
            if (IsDecompRow(b, t)) ctrl[CT_SELDECOMP][r] = Fp::One();
            // MBUSA carries BOTH digest handoffs (b1.Hout->b3, b5.Hout->b7).
            const bool loadA0 = (b == 1 || b == 5) && t >= 80 && t <= 87;
            const bool consShiftA = (b == 3 || b == 7) && t <= 6;
            if (loadA0) ctrl[CT_SELLOADA0][r] = Fp::One();
            if ((b == 3 || b == 7) && t <= 7) ctrl[CT_SELCONSA][r] = Fp::One();
            if (consShiftA) ctrl[CT_SELCONSSHIFTA][r] = Fp::One();
            if (r <= N - 2 && !loadA0 && !consShiftA) ctrl[CT_SELHOLDA][r] = Fp::One();
            // Mark the inert cross-section gap cells for zeroing.
            if (t >= 81) ctrl[CT_SELGAPBANK01][r] = Fp::One();
            if (t >= 80 && !IsDecompRow(b, t)) ctrl[CT_SELGAPBANK6][r] = Fp::One();
            // mod-n gadget + add-with-reduce live on exactly one row —
            // REPOINTED to ROW_CHILD (validating the child key k_i), not ROW_MASTER.
            if (r == ROW_CHILD) ctrl[CT_SELMODN][r] = Fp::One();
            else ctrl[CT_SELNOTMODN][r] = Fp::One();
            // public hardened index as a field value (byte-shift M4 term).
            ctrl[CT_INDEXVAL][r] = Fp(p.index);
            // ---- hardened CKD selectors ----
            if (r <= ROW_MASTER - 1) ctrl[CT_SELREGZERO][r] = Fp::One();     // rows <= 463
            if (r == ROW_MASTER) ctrl[CT_SELREGANCHOR][r] = Fp::One();       // row 464
            if (r >= ROW_MASTER && r <= N - 2) ctrl[CT_SELREGHOLD][r] = Fp::One();
            if (r == ROW_CHAIN_B4 || r == ROW_CHAIN_B6) ctrl[CT_SELCHAIN][r] = Fp::One();
            if (r == ROW_CHAIN_B4 + 1 || r == ROW_CHAIN_B6 + 1) ctrl[CT_SELCHAINRANGE][r] = Fp::One();
            // CPAR key-load: at b4/b6 round j (j=0..3) bank6 == CPAR word j.
            if ((b == 4 || b == 6) && t < 4) ctrl[CT_SELCPAR0 + t][r] = Fp::One();
            if (b == 4 && t < 4) ctrl[CT_SELIPADKEY][r] = Fp::One();
            if (b == 6 && t < 4) ctrl[CT_SELOPADKEY][r] = Fp::One();
            // b5 byte-shift gadget on exactly one row.
            if (r == ROW_BSHIFT) ctrl[CT_SELBSHIFT][r] = Fp::One();
            else ctrl[CT_SELNOTBSHIFT][r] = Fp::One();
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
    // hin Hin pins x 16 (b0,b1,b2,b3,b4,b6) + fs fs pins x 16 (b0,b2) + mixed bit
    // pins + 8 I_R' pins + 8 k_i pins + 1 (k_i<n) + 1 (I_L'<n) + 16 MBUSA row-0.
    uint32_t hin = 0, fs = 0;
    for (uint32_t b = 0; b < NBLOCKS; ++b) { if (p.has_hin_pin[b]) ++hin; if (p.has_fs_pin[b]) ++fs; }
    uint32_t n = hin * 16 + fs * 16 + 8 + 8 + 1 + 1 + 16;
    if (p.has_mixed) n += 64 - 8 * p.mixed_rho;
    return n;
}

std::vector<BoundaryPoint> BuildBoundary(const PublicPlan& p, std::span<const unsigned char> il,
                                         std::span<const unsigned char> ir, const std::vector<Fp>& bc)
{
    std::vector<BoundaryPoint> out;
    out.reserve(bc.size());
    size_t k = 0;
    // 1. Public Hin pins: IS(row 0) of b0,b1,b2,b3 (master) and b4,b6 (CKD ipad/
    //    opad key blocks, Hin=IV). b5/b7 Hin chain privately (no pin).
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
    // 3. Mixed-word padding pins: the wm15 bit bank decomposes W[m] at row m+15
    //    of b1; pin the 0x80 byte and trailing zero bytes, leaving the seed bytes
    //    free. Bit 63-8*rho is the 0x80 bit.
    if (p.has_mixed) {
        const uint32_t row = ROWS + p.mixed_word + 15;
        const uint32_t top = 63 - 8 * p.mixed_rho;
        for (uint32_t i = 0; i <= top; ++i)
            out.push_back({row, COL_BITS + 7 * WB + i, i == top ? Fp::One() : Fp::Zero(), bc[k++]});
    }
    // 4. I_R' (child chain code): b7.Hout words 4..7 on the held HOUT bus at
    //    ROW_CHILD. I_L' (words 0..3) is NOT pinned — it is internal now, consumed
    //    by the add-with-reduce (its < n gate is enforced in-circuit, step 5c).
    for (uint32_t w = 4; w < 8; ++w) {
        const uint64_t word = ReadBE64(ir.data() + 8 * (w - 4));
        for (uint32_t l = 0; l < HB; ++l)
            out.push_back({ROW_CHILD, COL_HOUT + w * HB + l, Fp(LimbOf(word, l)), bc[k++]});
    }
    // 5. k_i (child private key): the add-with-reduce OUTPUT limbs (MSB-first) at
    //    ROW_CHILD == the journal k_i.
    for (uint32_t j = 0; j < 8; ++j) {
        const uint64_t word = ReadBE64(il.data() + 8 * (j / 2));
        const uint32_t limb = (j % 2 == 0) ? static_cast<uint32_t>(word >> 32)
                                           : static_cast<uint32_t>(word & 0xFFFFFFFFu);
        out.push_back({ROW_CHILD, COL_C2_KI + j, Fp(limb), bc[k++]});
    }
    // 5b. repointed mod-n final borrow == 1  <=>  parse256(k_i) < n.
    out.push_back({ROW_CHILD, COL_NBOR + 0, Fp::One(), bc[k++]});
    // 5c. I_L' < n derivation gate: the raw-left borrow final == 1.
    out.push_back({ROW_CHILD, COL_C2_ILBOR + 0, Fp::One(), bc[k++]});
    // 6. Row-0 bus zero (hold anchor until the b1 gap loads it).
    for (uint32_t c = 0; c < 16; ++c) out.push_back({0, COL_MBUSA + c, Fp::Zero(), bc[k++]});
    return out;
}

void AbsorbPublicPreamble(FiatShamirChannel& channel, std::span<const unsigned char> binding32,
                          uint32_t seed_len, uint32_t index, std::span<const unsigned char> il,
                          std::span<const unsigned char> ir)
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
    unsigned char ix[4] = {static_cast<unsigned char>(index & 0xFF),
                           static_cast<unsigned char>((index >> 8) & 0xFF),
                           static_cast<unsigned char>((index >> 16) & 0xFF),
                           static_cast<unsigned char>((index >> 24) & 0xFF)};
    channel.Absorb(ix, 4);
    channel.Absorb(il.data(), il.size());
    channel.Absorb(ir.data(), ir.size());
}

// ============================================================================
// The constraint visitor — shared by the composition (prover LDE + verifier
// OOD) and the prover's native self-check. Emits (selector, residual) pairs in
// a FIXED order matching the coefficient squeeze.
// ============================================================================

struct RowView {
    const Fp* cur;
    const Fp* nxt;
    const Fp* ctrl;

    Fp Cur(uint32_t c) const { return cur[c]; }
    Fp Nxt(uint32_t c) const { return nxt[c]; }
    Fp Ctrl(uint32_t c) const { return ctrl[c]; }
    Fp Bit(uint32_t bank, uint32_t i) const { return cur[COL_BITS + bank * WB + i]; }
    Fp NxtBit(uint32_t bank, uint32_t i) const { return nxt[COL_BITS + bank * WB + i]; }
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
    // mod-n accessors.
    Fp Ilcr(uint32_t k, uint32_t j) const { return cur[COL_ILCR + k * 16 + j]; }
    Fp Ndiff(uint32_t k) const { return cur[COL_NDIFF + k]; }
    Fp Ndcr(uint32_t k, uint32_t j) const { return cur[COL_NDCR + k * 16 + j]; }
    Fp Nbor(uint32_t k) const { return cur[COL_NBOR + k]; }
    Fp Ninv(uint32_t k) const { return cur[COL_NINV + k]; }
    //! the mod-n validity+nonzero gadget is REPOINTED — Amod now reads the
    //! add-with-reduce OUTPUT k_i (8 big-endian 32-bit limbs, k=0=MSB), so the
    //! ILCR crumb range + borrow chain + S^-1 nonzero validate the CHILD key.
    Fp Amod(uint32_t k) const { return cur[COL_C2_KI + k]; }
    //! I_L' limb k (MSB-first) off the held b7.Hout bus (words 0..3 at ROW_CHILD).
    Fp ILpLimb(uint32_t k) const { return Hout(k / 2, (k % 2 == 0) ? 1 : 0); }
    //! k_par (master I_L) limb k (MSB-first) from the KPAR register.
    Fp KpLimb(uint32_t k) const { return Kpar(k / 2, (k % 2 == 0) ? 1 : 0); }
    // --- add-with-reduce accessors ---
    Fp Sum(uint32_t k) const { return cur[COL_C2_SUM + k]; }
    Fp Sumcr(uint32_t k, uint32_t j) const { return cur[COL_C2_SUMCR + k * 16 + j]; }
    Fp Scar(uint32_t k) const { return cur[COL_C2_SCAR + k]; }
    Fp Ge() const { return cur[COL_C2_GE]; }
    Fp Sdif(uint32_t k) const { return cur[COL_C2_SDIF + k]; }
    Fp Sdcr(uint32_t k, uint32_t j) const { return cur[COL_C2_SDCR + k * 16 + j]; }
    Fp Sbor(uint32_t k) const { return cur[COL_C2_SBOR + k]; }
    Fp Ki(uint32_t k) const { return cur[COL_C2_KI + k]; }
    Fp Kbor(uint32_t k) const { return cur[COL_C2_KBOR + k]; }
    Fp Ildf(uint32_t k) const { return cur[COL_C2_ILDF + k]; }
    Fp Ildcr(uint32_t k, uint32_t j) const { return cur[COL_C2_ILDCR + k * 16 + j]; }
    Fp Ilbor(uint32_t k) const { return cur[COL_C2_ILBOR + k]; }
    // --- hardened CKD accessors ---
    Fp Kpar(uint32_t w, uint32_t l) const { return cur[COL_KPAR + w * HB + l]; }
    Fp NxtKpar(uint32_t w, uint32_t l) const { return nxt[COL_KPAR + w * HB + l]; }
    Fp Cpar(uint32_t w, uint32_t l) const { return cur[COL_CPAR + w * HB + l]; }
    Fp NxtCpar(uint32_t w, uint32_t l) const { return nxt[COL_CPAR + w * HB + l]; }
    //! Whole 64-bit KPAR register word (limb0 + 2^32*limb1) — the byte-shift reads
    //! CPAR directly per-limb in H4, so only KparWord is needed as a whole word.
    Fp KparWord(uint32_t w) const { const PowTab& pw = Pows(); return Kpar(w, 0) + pw.two32 * Kpar(w, 1); }
    //! Whole 64-bit window word (message word M_j at this row).
    Fp WinWord(uint32_t j) const { const PowTab& pw = Pows(); return Win(j, 0) + pw.two32 * Win(j, 1); }
    Fp Lo8(uint32_t k) const { return cur[COL_LO8 + k]; }
    Fp Lo8cr(uint32_t k, uint32_t j) const { return cur[COL_LO8CR + k * 4 + j]; }
};

//! Recompose bank `bank`'s 64 bits into limb `limb`, XOR-ing each byte with
//! `cbyte` (the HMAC ipad/opad re-key). Ported verbatim from hkdf_air.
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

inline Fp Xor3(Fp a, Fp b, Fp c)
{
    const Fp two(2), four(4);
    return a + b + c - two * (a * b + a * c + b * c) + four * (a * b * c);
}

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

Fp RecompHalf(const RowView& v, uint32_t bank, uint32_t limb)
{
    const PowTab& pw = Pows();
    Fp acc = Fp::Zero();
    for (uint32_t j = 0; j < 32; ++j) acc = acc + pw.p2[j] * v.Bit(bank, limb * 32 + j);
    return acc;
}

Fp NxtRecompHalf(const RowView& v, uint32_t bank, uint32_t limb)
{
    const PowTab& pw = Pows();
    Fp acc = Fp::Zero();
    for (uint32_t j = 0; j < 32; ++j) acc = acc + pw.p2[j] * v.NxtBit(bank, limb * 32 + j);
    return acc;
}

//! Emit every transition/local constraint as (selector, residual) in fixed order.
template <typename Visitor>
void EmitConstraints(const RowView& v, Visitor&& emit)
{
    const PowTab& pw = Pows();
    const Fp one = Fp::One();
    const Fp two(2), three(3);
    const Fp two32 = pw.two32;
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
    const Fp selConsA = v.Ctrl(CT_SELCONSA);
    const Fp selConsShiftA = v.Ctrl(CT_SELCONSSHIFTA);
    const Fp selHoldA = v.Ctrl(CT_SELHOLDA);
    const Fp selGapBank01 = v.Ctrl(CT_SELGAPBANK01);
    const Fp selGapBank6 = v.Ctrl(CT_SELGAPBANK6);
    const Fp selMODN = v.Ctrl(CT_SELMODN);
    const Fp selNotModN = v.Ctrl(CT_SELNOTMODN);
    const Fp selRegZero = v.Ctrl(CT_SELREGZERO);
    const Fp selRegAnchor = v.Ctrl(CT_SELREGANCHOR);
    const Fp selRegHold = v.Ctrl(CT_SELREGHOLD);
    const Fp selChain = v.Ctrl(CT_SELCHAIN);
    const Fp selChainRange = v.Ctrl(CT_SELCHAINRANGE);
    const Fp selCpar[4] = {v.Ctrl(CT_SELCPAR0), v.Ctrl(CT_SELCPAR1), v.Ctrl(CT_SELCPAR2), v.Ctrl(CT_SELCPAR3)};
    const Fp selIpadKey = v.Ctrl(CT_SELIPADKEY);
    const Fp selOpadKey = v.Ctrl(CT_SELOPADKEY);
    const Fp selBShift = v.Ctrl(CT_SELBSHIFT);
    const Fp selNotBShift = v.Ctrl(CT_SELNOTBSHIFT);

    // ---- Group A: SHA-512 round core, re-bound onto WIN ----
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
    // A12. sigma recurrence over the COMMITTED window.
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
    for (uint32_t j = 1; j <= 16; ++j)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selNotLast, v.NxtWin(j, l) - v.Win(j - 1, l));
    for (uint32_t l = 0; l < HB; ++l) emit(selWpub, v.Win(0, l) - v.Ctrl(CT_WPUB + l));
    for (uint32_t l = 0; l < HB; ++l) emit(selW0, v.Win(0, l) - RecompHalf(v, 6, l));
    for (uint32_t j = 1; j <= 16; ++j)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selRow0, v.Win(j, l));
    for (uint32_t j = 0; j <= 16; ++j)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selGapZero, v.Win(j, l));

    // ---- Group C: committed HIN/HOUT chaining ----
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selRow0, v.HBus(w, l) - v.Cur(COL_IS + w * HB + l));
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selNotBlockLast, v.NxtHBus(w, l) - v.HBus(w, l));
    // Davies-Meyer feed-forward at the last round: HOUT = HBUS + OS.
    for (uint32_t w = 0; w < 8; ++w) {
        emit(selFF, v.HBus(w, 0) + v.Cur(COL_OS + w * HB + 0) - v.Hout(w, 0) - two32 * v.Ffc(w, 0));
        emit(selFF, v.HBus(w, 1) + v.Cur(COL_OS + w * HB + 1) + v.Ffc(w, 0) - v.Hout(w, 1) - two32 * v.Ffc(w, 1));
    }
    // last-round a'/e' range binding (banks 0/1 of the FOLLOWING gap row).
    for (uint32_t l = 0; l < HB; ++l) emit(selFF, NxtRecompHalf(v, 0, l) - v.Cur(COL_OS + 0 * HB + l));
    for (uint32_t l = 0; l < HB; ++l) emit(selFF, NxtRecompHalf(v, 1, l) - v.Cur(COL_OS + 4 * HB + l));
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selNotFF, v.Ffc(w, l));
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selHoutZero, v.Hout(w, l));
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selHoutHold, v.NxtHout(w, l) - v.Hout(w, l));
    for (uint32_t j = 0; j < 7; ++j)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selHoutShift, v.NxtHout(j, l) - v.Hout(j + 1, l));
    for (uint32_t l = 0; l < HB; ++l) emit(selHoutShift, v.NxtHout(7, l));

    // ---- Group D: gap-row decomposition + the MBUSA identity bus (b1 -> b3) ----
    for (uint32_t l = 0; l < HB; ++l) emit(selDecomp, RecompHalf(v, 6, l) - v.Hout(0, l));
    for (uint32_t j = 0; j < 7; ++j)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selLoadA0, v.NxtMBusA(j, l) - v.MBusA(j + 1, l));
    for (uint32_t l = 0; l < HB; ++l) emit(selLoadA0, v.NxtMBusA(7, l) - RecompHalf(v, 6, l));
    for (uint32_t l = 0; l < HB; ++l) emit(selConsA, v.Win(0, l) - v.MBusA(0, l));
    for (uint32_t j = 0; j < 7; ++j)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selConsShiftA, v.NxtMBusA(j, l) - v.MBusA(j + 1, l));
    for (uint32_t l = 0; l < HB; ++l) emit(selConsShiftA, v.NxtMBusA(7, l));
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selHoldA, v.NxtMBusA(w, l) - v.MBusA(w, l));

    // ---- Group F: gap-cell zeroing (no inert committed cell is free) ----
    for (uint32_t c = 0; c < 16; ++c) emit(selGapZero, v.Cur(COL_IS + c));
    for (uint32_t c = 0; c < 16; ++c) emit(selGapZero, v.Cur(COL_OS + c));
    for (uint32_t l = 0; l < HB; ++l) emit(selGapZero, v.Cur(COL_T1 + l));
    for (uint32_t l = 0; l < HB; ++l) emit(selGapZero, v.Cur(COL_T2 + l));
    for (uint32_t c = 0; c < 5 * (3 * HB); ++c) emit(selGapZero, v.Cur(COL_CARRY + c));
    for (uint32_t bank : {2u, 3u, 4u, 5u, 7u})
        for (uint32_t i = 0; i < WB; ++i) emit(selGapZero, v.Bit(bank, i));
    for (uint32_t i = 0; i < WB; ++i) emit(selGapBank01, v.Bit(0, i));
    for (uint32_t i = 0; i < WB; ++i) emit(selGapBank01, v.Bit(1, i));
    for (uint32_t i = 0; i < WB; ++i) emit(selGapBank6, v.Bit(6, i));

    // ---- Group G: mod-n master-validity gadget (b3 gap row, ROW_MASTER) ----
    // G1/G2. base-4 crumb booleanity c(c-1)(c-2)(c-3)=0 for the I_L and diff
    //        crumbs (constant selector; off-row cells are pinned 0 by selNotModN,
    //        which satisfies booleanity trivially). Degree 4 = the max degree.
    for (uint32_t k = 0; k < 8; ++k)
        for (uint32_t j = 0; j < 16; ++j) {
            const Fp c = v.Ilcr(k, j);
            emit(one, c * (c - one) * (c - two) * (c - three));
        }
    for (uint32_t k = 0; k < 8; ++k)
        for (uint32_t j = 0; j < 16; ++j) {
            const Fp c = v.Ndcr(k, j);
            emit(one, c * (c - one) * (c - two) * (c - three));
        }
    // G3. ILCR recomposition == a[k] read off the held HOUT bus (also range-checks
    //     each I_L limb canonical < 2^32).
    for (uint32_t k = 0; k < 8; ++k) {
        Fp acc = Fp::Zero();
        for (uint32_t j = 0; j < 16; ++j) acc = acc + pw.p4[j] * v.Ilcr(k, j);
        emit(selMODN, acc - v.Amod(k));
    }
    // G4. NDCR recomposition == diff[k] (range-checks each diff limb < 2^32).
    for (uint32_t k = 0; k < 8; ++k) {
        Fp acc = Fp::Zero();
        for (uint32_t j = 0; j < 16; ++j) acc = acc + pw.p4[j] * v.Ndcr(k, j);
        emit(selMODN, acc - v.Ndiff(k));
    }
    // G5. borrow-bit booleanity (constant selector; off-row zeroed).
    for (uint32_t k = 0; k < 8; ++k) {
        const Fp b = v.Nbor(k);
        emit(one, b * (b - one));
    }
    // G6. LSB->MSB borrow subtraction a[k]-n[k]-bor_in+2^32*bor_out-diff[k]=0.
    for (int k = 7; k >= 0; --k) {
        const Fp bor_in = (k == 7) ? Fp::Zero() : v.Nbor(static_cast<uint32_t>(k + 1));
        emit(selMODN, v.Amod(static_cast<uint32_t>(k)) - Fp(SECP_N[k]) - bor_in +
                          two32 * v.Nbor(static_cast<uint32_t>(k)) - v.Ndiff(static_cast<uint32_t>(k)));
    }
    // G7. final borrow (bor[0], out of the MSB) == 1: enforced as a boundary pin.
    // G8. nonzero: S = sum_k a[k] (< 2^35, no field wrap), S * inv - 1 = 0 with the
    //     single canonical inverse in NINV[0]; NINV[1..7] pinned 0 at the mod-n row.
    {
        Fp S = Fp::Zero();
        for (uint32_t k = 0; k < 8; ++k) S = S + v.Amod(k);
        emit(selMODN, S * v.Ninv(0) - one);
        for (uint32_t j = 1; j < 8; ++j) emit(selMODN, v.Ninv(j));
    }
    // G9. off-row zeroing: every mod-n committed cell is 0 on every non-mod-n row,
    //     so the honest trace is the UNIQUE valid one.
    for (uint32_t c = 0; c < MODN_SPAN; ++c) emit(selNotModN, v.Cur(COL_ILCR + c));

    // ---- Group H: hardened CKD HMAC (b4..b7) producing I' ----
    // H1. KPAR/CPAR private registers carry the (now private) master I_L/I_R
    //     forward. Pinned 0 on rows <= 463; anchored at row 464 to the held
    //     b3.Hout bus (KPAR <- words 0..3, CPAR <- words 4..7); held for r >= 464.
    for (uint32_t w = 0; w < 4; ++w)
        for (uint32_t l = 0; l < HB; ++l) {
            emit(selRegZero, v.Kpar(w, l));
            emit(selRegZero, v.Cpar(w, l));
            emit(selRegAnchor, v.Kpar(w, l) - v.Hout(w, l));
            emit(selRegAnchor, v.Cpar(w, l) - v.Hout(4 + w, l));
            emit(selRegHold, v.NxtKpar(w, l) - v.Kpar(w, l));
            emit(selRegHold, v.NxtCpar(w, l) - v.Cpar(w, l));
        }
    // H2. private block chaining: b5.Hin = b4.Hout, b7.Hin = b6.Hout (the other
    //     Hins are public boundary pins). Ported from hkdf_air C9.
    for (uint32_t w = 0; w < 8; ++w)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selChain, v.Nxt(COL_IS + w * HB + l) - v.Hout(w, l));
    // H3. chained-Hin d/h range binding: banks 6/7 at the chained block's row 0
    //     decompose IS[3]/IS[7], the two words the row-0 bank flow misses, so a
    //     wrong feed-forward carry cannot smuggle a +-2^32 shift across the chain.
    for (uint32_t l = 0; l < HB; ++l) emit(selChainRange, RecompHalf(v, 6, l) - v.Cur(COL_IS + 3 * HB + l));
    for (uint32_t l = 0; l < HB; ++l) emit(selChainRange, RecompHalf(v, 7, l) - v.Cur(COL_IS + 7 * HB + l));
    // H4. CPAR-sourced ipad/opad key load. HMAC(c_par, .) key block = c_par (32B,
    //     4 words) zero-padded to 128B, XOR ipad/opad: words 0..3 = c_par^pad,
    //     words 4..15 = pad (public, pinned via selWpub). At key-load row j, bank 6
    //     is bit-decomposed and pinned to CPAR word j; WIN[0] is its ^pad re-key.
    for (uint32_t j = 0; j < 4; ++j)
        for (uint32_t l = 0; l < HB; ++l)
            emit(selCpar[j], RecompHalf(v, 6, l) - v.Cpar(j, l));
    for (uint32_t l = 0; l < HB; ++l) emit(selIpadKey, v.Win(0, l) - XorRecompHalf(v, 6, l, 0x36));
    for (uint32_t l = 0; l < HB; ++l) emit(selOpadKey, v.Win(0, l) - XorRecompHalf(v, 6, l, 0x5c));
    // H5. the b5 byte-shift gadget on ROW_BSHIFT (b5 round 4). The shift register
    //     exposes WIN[4..0] = M0..M4 simultaneously, so the whole byte-shifted
    //     0x00||k_par||index message binding is a single row of relations. lo8_k =
    //     KPAR word k & 0xFF (range-checked via 4 base-4 crumbs); the 0x00 prefix
    //     shifts each k_par byte one position (all terms < 2^64 < p, no wrap). The
    //     hardened index 0x80000000 and the 0x80 pad byte are baked as 2^55 / 2^23.
    for (uint32_t k = 0; k < 4; ++k)
        for (uint32_t j = 0; j < 4; ++j) {
            const Fp c = v.Lo8cr(k, j);
            emit(one, c * (c - one) * (c - two) * (c - three));
        }
    for (uint32_t k = 0; k < 4; ++k) {
        Fp acc = Fp::Zero();
        for (uint32_t j = 0; j < 4; ++j) acc = acc + pw.p4[j] * v.Lo8cr(k, j);
        emit(selBShift, acc - v.Lo8(k));
    }
    emit(selBShift, v.WinWord(4) * pw.p2[8] + v.Lo8(0) - v.KparWord(0));
    emit(selBShift, (v.WinWord(3) - v.Lo8(0) * pw.p2[56]) * pw.p2[8] + v.Lo8(1) - v.KparWord(1));
    emit(selBShift, (v.WinWord(2) - v.Lo8(1) * pw.p2[56]) * pw.p2[8] + v.Lo8(2) - v.KparWord(2));
    emit(selBShift, (v.WinWord(1) - v.Lo8(2) * pw.p2[56]) * pw.p2[8] + v.Lo8(3) - v.KparWord(3));
    // index is PUBLIC now (journaled by the add-with-reduce): the M4 term index*2^24 reads the
    // verifier-recomputed control CT_INDEXVAL (= Fp(index)); the 0x80 pad = 2^23.
    emit(selBShift, v.WinWord(0) - v.Lo8(3) * pw.p2[56] - v.Ctrl(CT_INDEXVAL) * pw.p2[24] - pw.p2[23]);
    // H6. off-row zeroing of the byte-shift witnesses (LO8/LO8CR are inert
    //     on every non-byte-shift row, so the honest trace is the unique one).
    for (uint32_t k = 0; k < 4; ++k) emit(selNotBShift, v.Lo8(k));
    for (uint32_t k = 0; k < 4; ++k)
        for (uint32_t j = 0; j < 4; ++j)
            emit(selNotBShift, v.Lo8cr(k, j));

    // ---- Group I: add-with-reduce -> child key k_i = (I_L' + k_par) mod n ----
    // On ROW_CHILD (selMODN — shared with the REPOINTED mod-n gadget, whose Amod
    // now reads k_i, giving k_i crumb-range + k_i < n + k_i != 0). Off-row cells
    // zeroed by selNotModN. Limbs MSB-first (k=0..7); carries/borrows LSB->MSB.
    // I1. add-carry / ge / borrow-bit booleanity (constant selector; off-zeroed).
    for (uint32_t k = 0; k < 8; ++k) {
        const Fp c = v.Scar(k); emit(one, c * (c - one));
        const Fp sb = v.Sbor(k); emit(one, sb * (sb - one));
        const Fp kb = v.Kbor(k); emit(one, kb * (kb - one));
        const Fp ib = v.Ilbor(k); emit(one, ib * (ib - one));
    }
    { const Fp g = v.Ge(); emit(one, g * (g - one)); }
    // I2. base-4 crumb booleanity for s, (s-n), (I_L'-n) diff limbs. Degree 4.
    for (uint32_t k = 0; k < 8; ++k)
        for (uint32_t j = 0; j < 16; ++j) {
            const Fp a = v.Sumcr(k, j); emit(one, a * (a - one) * (a - two) * (a - three));
            const Fp b = v.Sdcr(k, j);  emit(one, b * (b - one) * (b - two) * (b - three));
            const Fp c = v.Ildcr(k, j); emit(one, c * (c - one) * (c - two) * (c - three));
        }
    // I3. crumb recompositions (range-check s, (s-n), (I_L'-n) canonical < 2^32).
    for (uint32_t k = 0; k < 8; ++k) {
        Fp as = Fp::Zero(), bs = Fp::Zero(), cs = Fp::Zero();
        for (uint32_t j = 0; j < 16; ++j) {
            as = as + pw.p4[j] * v.Sumcr(k, j);
            bs = bs + pw.p4[j] * v.Sdcr(k, j);
            cs = cs + pw.p4[j] * v.Ildcr(k, j);
        }
        emit(selMODN, as - v.Sum(k));
        emit(selMODN, bs - v.Sdif(k));
        emit(selMODN, cs - v.Ildf(k));
    }
    // I4. the ADD s = I_L' + k_par: ILp(k)+Kp(k)+cin - s[k] - 2^32*scar[k] = 0.
    //     c_out = Scar(0) (carry out of the MSB) — the 257th sum bit.
    for (int k = 7; k >= 0; --k) {
        const uint32_t u = static_cast<uint32_t>(k);
        const Fp cin = (k == 7) ? Fp::Zero() : v.Scar(u + 1);
        emit(selMODN, v.ILpLimb(u) + v.KpLimb(u) + cin - v.Sum(u) - two32 * v.Scar(u));
    }
    // I5. COMPARE s vs n (borrow): s[k]-n[k]-bin+2^32*sbor[k]-sdif[k]=0. b_msb=Sbor(0).
    //     ge = c_out + (1-c_out)(1-b_msb) (boolean, from I1).
    for (int k = 7; k >= 0; --k) {
        const uint32_t u = static_cast<uint32_t>(k);
        const Fp bin = (k == 7) ? Fp::Zero() : v.Sbor(u + 1);
        emit(selMODN, v.Sum(u) - Fp(SECP_N[u]) - bin + two32 * v.Sbor(u) - v.Sdif(u));
    }
    {
        const Fp cout = v.Scar(0), bmsb = v.Sbor(0);
        emit(selMODN, v.Ge() - (cout + (one - cout) * (one - bmsb)));
    }
    // I6. REDUCE k_i = s - ge*n: s[k]-ge*n[k]-kbin+2^32*kbor[k]-k_i[k]=0.
    //     Canonicity crux: kbor[0] (top reduce borrow) == c_out (top add carry).
    for (int k = 7; k >= 0; --k) {
        const uint32_t u = static_cast<uint32_t>(k);
        const Fp kbin = (k == 7) ? Fp::Zero() : v.Kbor(u + 1);
        emit(selMODN, v.Sum(u) - v.Ge() * Fp(SECP_N[u]) - kbin + two32 * v.Kbor(u) - v.Ki(u));
    }
    emit(selMODN, v.Kbor(0) - v.Scar(0));
    // I7. I_L' < n derivation gate (separate borrow on the raw b7.Hout left):
    //     ILp(k)-n[k]-bin+2^32*ilbor[k]-ildf[k]=0; final borrow Ilbor(0)==1 (pinned).
    for (int k = 7; k >= 0; --k) {
        const uint32_t u = static_cast<uint32_t>(k);
        const Fp bin = (k == 7) ? Fp::Zero() : v.Ilbor(u + 1);
        emit(selMODN, v.ILpLimb(u) - Fp(SECP_N[u]) - bin + two32 * v.Ilbor(u) - v.Ildf(u));
    }
    // I8. off-row zeroing: every add-with-reduce cell is 0 on every non-child row.
    for (uint32_t c = 0; c < C2_SPAN; ++c) emit(selNotModN, v.Cur(COL_C2_SUM + c));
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
        std::vector<Fp> zero_cur(CKD_NUM_COLUMNS, Fp::Zero());
        std::vector<Fp> zero_nxt(CKD_NUM_COLUMNS, Fp::Zero());
        std::vector<Fp> zero_ctrl(NUM_CTRL, Fp::Zero());
        RowView v{zero_cur.data(), zero_nxt.data(), zero_ctrl.data()};
        CountVisitor cv;
        EmitConstraints(v, cv);
        return cv.n;
    }();
    return count;
}

struct CkdCoeffs {
    std::vector<Fp> tc;
    std::vector<Fp> bc;
};

void SqueezeCkdCoeffs(FiatShamirChannel& channel, uint32_t num_boundary, CkdCoeffs& c)
{
    c.tc.resize(NumTransitionConstraints());
    for (auto& v : c.tc) v = channel.SqueezeField();
    c.bc.resize(num_boundary);
    for (auto& v : c.bc) v = channel.SqueezeField();
}

// ============================================================================
// Local copies of the STK2/sha_air verifier + prover helpers (lane discipline).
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

bool VerifyFRILocal(const CkdStarkProof& proof, const std::vector<Fp>& fri_alphas,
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

class CkdProofReader {
    const unsigned char* m_data;
    size_t m_size;
    size_t m_pos{0};
public:
    explicit CkdProofReader(std::span<const unsigned char> data) : m_data(data.data()), m_size(data.size()) {}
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

bool ValidateCkdParams(const CkdStarkProof& p)
{
    if (!IsPow2(p.trace_length) || p.trace_length != N) return false;
    if (p.num_columns != CKD_NUM_COLUMNS) return false;
    if (p.blowup_factor != CKD_BLOWUP_FACTOR) return false;
    if (p.num_queries != CKD_NUM_QUERIES) return false;
    if (p.fri_layers == 0 || p.fri_layers != CanonicalFriLayers(p.trace_length)) return false;
    if (p.seed_len < CKD_MIN_SEED_LEN || p.seed_len > CKD_MAX_SEED_LEN) return false;
    if ((p.index & 0x80000000u) == 0) return false; // hardened index only
    // I_L / I_R are raw 32-byte big-endian values; the boundary pins reduce each
    // 32-bit half canonically, so no Goldilocks-limb aliasing is possible.
    if (p.il.size() != 32 || p.ir.size() != 32) return false;
    return true;
}

} // namespace

// ============================================================================
// Exact length + deserialization
// ============================================================================

uint64_t CkdProofExactLength()
{
    const uint32_t fri_layers = CanonicalFriLayers(N);
    const uint64_t lde = static_cast<uint64_t>(N) * CKD_BLOWUP_FACTOR;
    const uint32_t depth = Log2Exact(lde);
    uint32_t final_domain = 0;
    if (!stark::FinalFriDomainSize(static_cast<uint32_t>(lde), fri_layers, final_domain)) return 0;
    uint32_t final_len = 0;
    if (!stark::FinalFriPolynomialLength(final_domain, CKD_BLOWUP_FACTOR, final_len)) return 0;

    const uint64_t header = 4 + 1 + 4 * 5 + 8;      // magic+ver + 5 u32 + nonce
    const uint64_t publics = 2 + 4 + 32 + 32;       // seed_len, index, k_i, I_R'
    const uint64_t commitments = 2 * 32;
    const uint64_t ood = (2ULL * CKD_NUM_COLUMNS + 1) * 8;
    const uint64_t fri_commits = static_cast<uint64_t>(fri_layers) * 32;
    const uint64_t fri_final = static_cast<uint64_t>(final_len) * 8;
    uint64_t per_query = static_cast<uint64_t>(CKD_NUM_COLUMNS) * 8 + static_cast<uint64_t>(depth) * 32;
    per_query += 8 + static_cast<uint64_t>(depth) * 32;
    for (uint32_t l = 0; l < fri_layers; ++l) per_query += 2 * 8 + static_cast<uint64_t>(depth - 1 - l) * 32;
    return header + publics + commitments + ood + fri_commits + fri_final +
           static_cast<uint64_t>(CKD_NUM_QUERIES) * per_query;
}

bool DeserializeCkdProof(std::span<const unsigned char> data, CkdStarkProof& proof)
{
    if (data.size() > CKD_MAX_PROOF_BYTES) return false;
    if (data.size() < 69) return false;
    CkdProofReader reader(data);
    unsigned char magic[4];
    if (!reader.ReadBytes(magic, 4)) return false;
    if (std::memcmp(magic, CKD_PROOF_MAGIC, 4) != 0) return false;
    uint8_t version = 0;
    if (!reader.ReadU8(version) || version != CKD_PROOF_VERSION) return false;
    if (!reader.ReadU32LE(proof.trace_length)) return false;
    if (!reader.ReadU32LE(proof.num_columns)) return false;
    if (!reader.ReadU32LE(proof.blowup_factor)) return false;
    if (!reader.ReadU32LE(proof.num_queries)) return false;
    if (!reader.ReadU32LE(proof.fri_layers)) return false;
    if (!reader.ReadU64LE(proof.grinding_nonce)) return false;

    if (!reader.ReadU16LE(proof.seed_len)) return false;
    if (!reader.ReadU32LE(proof.index)) return false;
    proof.il.assign(32, 0);
    proof.ir.assign(32, 0);
    if (!reader.ReadBytes(proof.il.data(), 32)) return false;
    if (!reader.ReadBytes(proof.ir.data(), 32)) return false;

    if (!ValidateCkdParams(proof)) return false;
    if (data.size() != CkdProofExactLength()) return false;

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

//! Build the committed trace (992 x 1024) for a witness plan. `forced_il`/
//! `forced_ir` (non-null) override the b7.Hout HOUT bus so the TEST-ONLY
//! forged-I' path can commit a mismatched CKD output (the verifier rejects via
//! the feed-forward binding + boundary pin).
//! Returns false on any internal inconsistency (fail-closed). Caller cleanses.
bool BuildTrace(const WitnessPlan& wp, TraceCols& trace,
                const unsigned char* forced_il, const unsigned char* forced_ir)
{
    trace.assign(CKD_NUM_COLUMNS, std::vector<Fp>(N, Fp::Zero()));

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

            const uint64_t bankWord[6] = {a, bb, c, e, f, g};
            for (uint32_t bk = 0; bk < 6; ++bk)
                for (uint32_t i = 0; i < WB; ++i)
                    trace[COL_BITS + bk * WB + i][row] = Fp((bankWord[bk] >> i) & 1);
            uint64_t bank6v = 0, bank7v = 0;
            if (t >= 16) { bank6v = blk.W[t - 2]; bank7v = blk.W[t - 15]; }
            if (t == 0 && b == 1) bank6v = blk.W[0]; // selW0
            // chained-Hin d/h range binding (banks 6/7 decompose IS[3]/IS[7]).
            if (t == 0 && (b == 5 || b == 7)) { bank6v = blk.Hin[3]; bank7v = blk.Hin[7]; }
            // CPAR-sourced ipad/opad key load (bank 6 = c_par word t).
            if ((b == 4 || b == 6) && t < 4) bank6v = ReadBE64(wp.ir + 8 * t);
            for (uint32_t i = 0; i < WB; ++i) {
                trace[COL_BITS + 6 * WB + i][row] = Fp((bank6v >> i) & 1);
                trace[COL_BITS + 7 * WB + i][row] = Fp((bank7v >> i) & 1);
            }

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
                    if (cout > 7) return false;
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

            for (uint32_t j = 0; j <= 16; ++j) {
                const uint64_t wv = (j <= t) ? blk.W[t - j] : 0;
                for (uint32_t l = 0; l < HB; ++l)
                    trace[COL_WIN + j * HB + l][row] = Fp(LimbOf(wv, l));
            }
        }
        if (std::memcmp(s, blk.fs, sizeof(s)) != 0) return false;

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
                const uint64_t c_hi = (sum_hi >> 32) & 1;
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
            // b7.Hout[4..7] override for the forged-I_R' test path: the SHA
            // feed-forward binding then contradicts the forced child chain code
            // and the verifier rejects (the prover self-check is skipped there).
            // (forced_il forges the journal k_i instead — applied to COL_C2_KI
            // after the add-with-reduce fill below.)
            if (b == 7 && forced_ir) {
                for (int m = 0; m < 4; ++m) cur8[4 + m] = ReadBE64(forced_ir + 8 * m);
            }
            auto write_hout = [&](uint32_t t) {
                for (uint32_t w = 0; w < 8; ++w)
                    for (uint32_t l = 0; l < HB; ++l)
                        trace[COL_HOUT + w * HB + l][b * ROWS + t] = Fp(LimbOf(cur8[w], l));
            };
            write_hout(79);
            for (uint32_t t = 80; t < ROWS; ++t) {
                const uint32_t prev = t - 1;
                const bool shifted = ((b == 1 || b == 5) && prev >= 80 && prev <= 86);
                if (shifted) {
                    for (int j = 0; j < 7; ++j) cur8[j] = cur8[j + 1];
                    cur8[7] = 0;
                }
                write_hout(t);
            }
        }

        // ---- gap-row bank fills ----
        {
            const uint32_t row80 = b * ROWS + 80;
            for (uint32_t i = 0; i < WB; ++i) {
                trace[COL_BITS + 0 * WB + i][row80] = Fp((blk.fs[0] >> i) & 1);
                trace[COL_BITS + 1 * WB + i][row80] = Fp((blk.fs[4] >> i) & 1);
            }
            for (uint32_t t = 80; t < ROWS; ++t) {
                if (!IsDecompRow(b, t)) continue;
                const uint64_t wv = blk.Hout[t - 80];
                for (uint32_t i = 0; i < WB; ++i)
                    trace[COL_BITS + 6 * WB + i][b * ROWS + t] = Fp((wv >> i) & 1);
            }
        }
    }

    // ---- MBUSA identity bus (b1.Hout -> b3 msg, then b5.Hout -> b7 msg) ----
    {
        uint64_t A[8] = {0};
        for (uint32_t r = 0; r < N; ++r) {
            const uint32_t b = r / ROWS, t = r % ROWS;
            for (uint32_t w = 0; w < 8; ++w)
                for (uint32_t l = 0; l < HB; ++l)
                    trace[COL_MBUSA + w * HB + l][r] = Fp(LimbOf(A[w], l));
            const bool loadA0 = (b == 1 || b == 5) && t >= 80 && t <= 87;
            const bool consShiftA = (b == 3 || b == 7) && t <= 6;
            if (loadA0) {
                const uint64_t front = wp.blk[b].Hout[t - 80];
                for (int j = 0; j < 7; ++j) A[j] = A[j + 1];
                A[7] = front;
            } else if (consShiftA) {
                for (int j = 0; j < 7; ++j) A[j] = A[j + 1];
                A[7] = 0;
            }
        }
        memory_cleanse(A, sizeof(A));
    }

    // ---- KPAR/CPAR private registers: 0 for rows <= 463, master I_L/I_R for
    //      rows >= 464 (anchored to b3.Hout, held forward). ----
    for (uint32_t r = ROW_MASTER; r < N; ++r)
        for (uint32_t w = 0; w < 4; ++w)
            for (uint32_t l = 0; l < HB; ++l) {
                trace[COL_KPAR + w * HB + l][r] = Fp(LimbOf(ReadBE64(wp.il + 8 * w), l));
                trace[COL_CPAR + w * HB + l][r] = Fp(LimbOf(ReadBE64(wp.ir + 8 * w), l));
            }

    // ---- b5 byte-shift witnesses on ROW_BSHIFT: lo8_k = KPAR word k & 0xFF,
    //      each a base-4 crumb decomposition. Zero on every other row. ----
    for (uint32_t k = 0; k < 4; ++k) {
        const uint32_t lo8 = static_cast<uint32_t>(ReadBE64(wp.il + 8 * k) & 0xFFu);
        trace[COL_LO8 + k][ROW_BSHIFT] = Fp(lo8);
        for (uint32_t j = 0; j < 4; ++j)
            trace[COL_LO8CR + k * 4 + j][ROW_BSHIFT] = Fp((lo8 >> (2 * j)) & 3);
    }

    // ---- add-with-reduce + the REPOINTED mod-n gadget, on ROW_CHILD ----
    {
        // I_L' read from the held b7.Hout bus (words 0..3, possibly forged), and
        // k_par from the KPAR register, exactly as the constraints read them.
        uint32_t ilp_l[8], kp_l[8];
        for (uint32_t k = 0; k < 8; ++k) {
            const uint32_t w = k / 2, l = (k % 2 == 0) ? 1u : 0u;
            ilp_l[k] = static_cast<uint32_t>(trace[COL_HOUT + w * HB + l][ROW_CHILD].m_val);
            kp_l[k] = static_cast<uint32_t>(trace[COL_KPAR + w * HB + l][ROW_CHILD].m_val);
        }
        ReduceWitness rw;
        ComputeReduceWitness(ilp_l, kp_l, rw);
        auto crumbs = [&](uint32_t base, uint32_t k, uint32_t val) {
            for (uint32_t j = 0; j < 16; ++j) trace[base + k * 16 + j][ROW_CHILD] = Fp((val >> (2 * j)) & 3);
        };
        for (uint32_t k = 0; k < 8; ++k) {
            trace[COL_C2_SUM + k][ROW_CHILD] = Fp(rw.s[k]);   crumbs(COL_C2_SUMCR, k, rw.s[k]);
            trace[COL_C2_SCAR + k][ROW_CHILD] = Fp(rw.scar[k]);
            trace[COL_C2_SDIF + k][ROW_CHILD] = Fp(rw.sdif[k]); crumbs(COL_C2_SDCR, k, rw.sdif[k]);
            trace[COL_C2_SBOR + k][ROW_CHILD] = Fp(rw.sbor[k]);
            trace[COL_C2_KI + k][ROW_CHILD] = Fp(rw.ki[k]);
            trace[COL_C2_KBOR + k][ROW_CHILD] = Fp(rw.kbor[k]);
            trace[COL_C2_ILDF + k][ROW_CHILD] = Fp(rw.ildf[k]); crumbs(COL_C2_ILDCR, k, rw.ildf[k]);
            trace[COL_C2_ILBOR + k][ROW_CHILD] = Fp(rw.ilbor[k]);
        }
        trace[COL_C2_GE][ROW_CHILD] = Fp(rw.ge);
        // The REPOINTED mod-n validity+nonzero gadget over k_i (Amod = COL_C2_KI):
        // crumb range (ILCR), k_i - n borrow (NBOR[0] pinned == 1), nonzero (NINV).
        ModNWitness mw;
        ComputeModNWitness(rw.ki, mw);
        for (uint32_t k = 0; k < 8; ++k) {
            for (uint32_t j = 0; j < 16; ++j) {
                trace[COL_ILCR + k * 16 + j][ROW_CHILD] = Fp((rw.ki[k] >> (2 * j)) & 3);
                trace[COL_NDCR + k * 16 + j][ROW_CHILD] = Fp((mw.diff[k] >> (2 * j)) & 3);
            }
            trace[COL_NDIFF + k][ROW_CHILD] = Fp(mw.diff[k]);
            trace[COL_NBOR + k][ROW_CHILD] = Fp(mw.bor[k]);
        }
        trace[COL_NINV + 0][ROW_CHILD] = mw.sinv; // NINV[1..7] stay 0
        // Forged-k_i test path: overwrite the reduce output with the forced journal
        // k_i (MSB-first limbs). The reduce constraint (s - ge*n - k_i = 0) then
        // contradicts it and the verifier rejects (self-check skipped on that path).
        if (forced_il) {
            for (uint32_t k = 0; k < 8; ++k) {
                const uint32_t limb = (static_cast<uint32_t>(forced_il[4 * k]) << 24) |
                                      (static_cast<uint32_t>(forced_il[4 * k + 1]) << 16) |
                                      (static_cast<uint32_t>(forced_il[4 * k + 2]) << 8) |
                                      static_cast<uint32_t>(forced_il[4 * k + 3]);
                trace[COL_C2_KI + k][ROW_CHILD] = Fp(limb);
            }
        }
    }
    return true;
}

//! Native self-check of every constraint over the built trace (prover gate).
bool CheckTrace(const TraceCols& trace, const TraceCols& ctrl,
                const std::vector<BoundaryPoint>& boundary)
{
    std::vector<Fp> cur(CKD_NUM_COLUMNS), nxt(CKD_NUM_COLUMNS), ctv(NUM_CTRL);
    for (uint32_t r = 0; r < N; ++r) {
        const uint32_t rn = (r + 1) % N;
        for (uint32_t c = 0; c < CKD_NUM_COLUMNS; ++c) { cur[c] = trace[c][r]; nxt[c] = trace[c][rn]; }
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

// ============================================================================
// The seg-2 NON-HARDENED CKD/HMAC AIR (standalone, additive).
//
// A 4-block (512-row) CKD HMAC over the SAME committed column layout and the SAME
// selector-driven EmitConstraints / RowView / CheckVisitor as the hardened master circuit's hardened path
// (which is a NO-OP-preserving reuse: EmitConstraints reads only selectors + the
// fixed column map, never a block index or N). The block roles map onto the hardened master circuit's
// CKD half b4..b7:  s0=inner ipad(c_par), s1=data(serP||index), s2=outer
// opad(c_par), s3=outer digest -> I'.  k_par/c_par are direct held-register
// witnesses (anchored at row 0, held to N-2 by selRegHold); the message data
// block is FULLY PUBLIC so the byte-shift/KPAR gadget is dropped (selBShift off,
// LO8/LO8CR inert 0). The add-with-reduce + REPOINTED mod-n over k_i sit on the
// s3 gap (row 464). k_par is bound to C_k by the existing Poseidon gadget
// (eccomplete::CkGadgetOverScalar), reused verbatim.
// ============================================================================
namespace {

constexpr uint32_t S2_NBLOCKS = 4;
constexpr uint32_t S2_N = S2_NBLOCKS * ROWS;         // 512
constexpr uint32_t S2_ROW_CHILD = 3 * ROWS + 80;     // 464 (s3 gap: add-with-reduce + mod-n)
constexpr uint32_t S2_ROW_CHAIN0 = 0 * ROWS + 127;   // 127 (s0.Hout -> s1.Hin)
constexpr uint32_t S2_ROW_CHAIN2 = 2 * ROWS + 127;   // 383 (s2.Hout -> s3.Hin)
constexpr uint32_t S2_MSG_BYTES = 37;                // serP(33) || ser32(index)(4)
static_assert(S2_N == 512, "seg-2 trace is 4 blocks x 128 rows");
static_assert(S2_ROW_CHILD == 464, "seg-2 child row is the s3 gap");

//! seg-2 witness — the 4 CKD blocks + parent/child scalars + serP.
struct Seg2Witness {
    BlockData blk[S2_NBLOCKS];
    unsigned char kpar[32];  // parent private key (PRIVATE witness)
    unsigned char cpar[32];  // parent chain code (PRIVATE witness)
    unsigned char ilp[32];   // I_L' (HMAC-left, pre-add) — PRIVATE
    unsigned char irp[32];   // I_R' (child chain code) — journal
    unsigned char ki[32];    // k_i = (I_L' + k_par) mod n — journal
    unsigned char serp[33];  // serP(P) — PUBLIC message input
    uint32_t index{1};
    ~Seg2Witness()
    {
        memory_cleanse(blk, sizeof(blk));
        memory_cleanse(kpar, sizeof(kpar));
        memory_cleanse(cpar, sizeof(cpar));
        memory_cleanse(ilp, sizeof(ilp));
        memory_cleanse(ki, sizeof(ki));
    }
};

//! seg-2 public plan — the whole data block is public; no fs pins (the CKD key
//! compressions depend on the private c_par).
struct Seg2Plan {
    uint32_t index{1};
    bool wpub[S2_NBLOCKS][16]{};
    uint64_t wval[S2_NBLOCKS][16]{};
    bool has_hin_pin[S2_NBLOCKS]{}; // s0/s2 key blocks: Hin = IV
    uint64_t hin_pin[S2_NBLOCKS][8]{};
};

bool BuildSeg2Plan(uint32_t index, const unsigned char serp[33], Seg2Plan& p)
{
    if (index & 0x80000000u) return false; // non-hardened only
    p.index = index;
    // s0 (inner ipad key): words 0..3 = c_par^0x36 PRIVATE (key-load), 4..15 = 0x36.. PUBLIC; Hin = IV.
    for (uint32_t w = 4; w < 16; ++w) { p.wpub[0][w] = true; p.wval[0][w] = XPAD_I; }
    p.has_hin_pin[0] = true;
    for (int i = 0; i < 8; ++i) p.hin_pin[0][i] = IV512[i];
    // s1 (data block): serP(33) || ser32(index)(4) || 0x80 || zeros || len 1320. ALL 16 words PUBLIC.
    {
        unsigned char buf[128] = {0};
        std::memcpy(buf, serp, 33);
        buf[33] = static_cast<unsigned char>(index >> 24);
        buf[34] = static_cast<unsigned char>(index >> 16);
        buf[35] = static_cast<unsigned char>(index >> 8);
        buf[36] = static_cast<unsigned char>(index);
        buf[37] = 0x80;
        WriteBE64(buf + 120, static_cast<uint64_t>(128 + S2_MSG_BYTES) * 8); // 1320
        for (uint32_t w = 0; w < 16; ++w) { p.wpub[1][w] = true; p.wval[1][w] = ReadBE64(buf + 8 * w); }
    }
    // s2 (outer opad key): words 0..3 = c_par^0x5c PRIVATE, 4..15 = 0x5c.. PUBLIC; Hin = IV.
    for (uint32_t w = 4; w < 16; ++w) { p.wpub[2][w] = true; p.wval[2][w] = XPAD_O; }
    p.has_hin_pin[2] = true;
    for (int i = 0; i < 8; ++i) p.hin_pin[2][i] = IV512[i];
    // s3 (outer digest): words 0..7 = s1.Hout (bus-fed) PRIVATE, 8..15 = 0x80 || zeros || len 1536 PUBLIC.
    for (uint32_t w = 8; w < 16; ++w) {
        p.wpub[3][w] = true;
        p.wval[3][w] = (w == 8) ? (0x80ULL << 56) : (w == 15 ? 1536ULL : 0ULL);
    }
    // s1/s3 chain privately (Hin = prior Hout): no Hin pin.
    return true;
}

bool BuildSeg2Witness(std::span<const unsigned char> k_par, std::span<const unsigned char> c_par,
                      uint32_t index, const Seg2Plan& p, Seg2Witness& w)
{
    if (k_par.size() != 32 || c_par.size() != 32) return false;
    if (index & 0x80000000u) return false;
    std::memcpy(w.kpar, k_par.data(), 32);
    std::memcpy(w.cpar, c_par.data(), 32);
    w.index = index;

    // serP(P), P = k_par * G (existing seg-1 libsecp-locked helper).
    {
        eccomplete::AffinePoint P;
        if (!eccomplete::ScalarMulG(k_par, P)) return false;
        const auto ser = eccomplete::SerpCompressed(P);
        std::memcpy(w.serp, ser.data(), 33);
    }

    // s0: inner ipad key block — words 0..3 = c_par^ipad, 4..15 = ipad. Hin = IV.
    for (uint32_t j = 0; j < 4; ++j) w.blk[0].M[j] = ReadBE64(w.cpar + 8 * j) ^ XPAD_I;
    for (uint32_t j = 4; j < 16; ++j) w.blk[0].M[j] = p.wval[0][j];
    for (int i = 0; i < 8; ++i) w.blk[0].Hin[i] = IV512[i];
    RunBlock(w.blk[0]);

    // s1: data block — public serP||index||pad; Hin = s0.Hout (private chain).
    for (uint32_t j = 0; j < 16; ++j) w.blk[1].M[j] = p.wval[1][j];
    for (int i = 0; i < 8; ++i) w.blk[1].Hin[i] = w.blk[0].Hout[i];
    RunBlock(w.blk[1]); // s1.Hout = CKD inner HMAC digest

    // s2: outer opad key block — words 0..3 = c_par^opad, 4..15 = opad. Hin = IV.
    for (uint32_t j = 0; j < 4; ++j) w.blk[2].M[j] = ReadBE64(w.cpar + 8 * j) ^ XPAD_O;
    for (uint32_t j = 4; j < 16; ++j) w.blk[2].M[j] = p.wval[2][j];
    for (int i = 0; i < 8; ++i) w.blk[2].Hin[i] = IV512[i];
    RunBlock(w.blk[2]);

    // s3: outer digest — words 0..7 = s1.Hout, 8..15 = pad. Hin = s2.Hout.
    for (uint32_t j = 0; j < 8; ++j) w.blk[3].M[j] = w.blk[1].Hout[j];
    for (uint32_t j = 8; j < 16; ++j) w.blk[3].M[j] = p.wval[3][j];
    for (int i = 0; i < 8; ++i) w.blk[3].Hin[i] = w.blk[2].Hout[i];
    RunBlock(w.blk[3]); // s3.Hout = I' = I_L' || I_R'

    for (int m = 0; m < 4; ++m) WriteBE64(w.ilp + 8 * m, w.blk[3].Hout[m]);
    for (int m = 0; m < 4; ++m) WriteBE64(w.irp + 8 * m, w.blk[3].Hout[4 + m]);

    // plan public-word cross-check (fail-closed).
    for (uint32_t b = 0; b < S2_NBLOCKS; ++b)
        for (uint32_t j = 0; j < 16; ++j)
            if (p.wpub[b][j] && w.blk[b].M[j] != p.wval[b][j]) return false;

    // Independent oracle: I' = HMAC-SHA512(c_par, serP || ser32(index)) via
    // crypto/hmac_sha512 (never the trace builder / a self-oracle).
    {
        unsigned char msg[S2_MSG_BYTES];
        std::memcpy(msg, w.serp, 33);
        msg[33] = static_cast<unsigned char>(index >> 24);
        msg[34] = static_cast<unsigned char>(index >> 16);
        msg[35] = static_cast<unsigned char>(index >> 8);
        msg[36] = static_cast<unsigned char>(index);
        unsigned char native[64];
        CHMAC_SHA512{w.cpar, 32}.Write(msg, sizeof(msg)).Finalize(native);
        const bool same = std::memcmp(native, w.ilp, 32) == 0 && std::memcmp(native + 32, w.irp, 32) == 0;
        memory_cleanse(native, sizeof(native));
        if (!same) return false;
    }

    // add-with-reduce k_i = (parse256(I_L') + k_par) mod n, the SAME borrow/carry
    // logic the trace proves. Also enforces the invalid-child gate implicitly via
    // the NonHardenedChild ground-truth cross-check below.
    {
        uint32_t ilp_l[8], kp_l[8];
        for (uint32_t k = 0; k < 8; ++k) {
            const uint64_t wi = ReadBE64(w.ilp + 8 * (k / 2));
            const uint64_t wk = ReadBE64(w.kpar + 8 * (k / 2));
            ilp_l[k] = (k % 2 == 0) ? static_cast<uint32_t>(wi >> 32) : static_cast<uint32_t>(wi & 0xFFFFFFFFu);
            kp_l[k]  = (k % 2 == 0) ? static_cast<uint32_t>(wk >> 32) : static_cast<uint32_t>(wk & 0xFFFFFFFFu);
        }
        ReduceWitness rw;
        ComputeReduceWitness(ilp_l, kp_l, rw);
        for (uint32_t k = 0; k < 8; ++k) {
            w.ki[4 * k + 0] = static_cast<unsigned char>(rw.ki[k] >> 24);
            w.ki[4 * k + 1] = static_cast<unsigned char>(rw.ki[k] >> 16);
            w.ki[4 * k + 2] = static_cast<unsigned char>(rw.ki[k] >> 8);
            w.ki[4 * k + 3] = static_cast<unsigned char>(rw.ki[k]);
        }
    }

    // GROUND TRUTH: NonHardenedChild (fixture-locked; ScalarMulG + CHMAC_SHA512 +
    // libsecp add-mod-n; fails closed on the invalid-child rule).
    {
        std::array<unsigned char, 32> cp, cc;
        if (!eccomplete::NonHardenedChild(k_par, c_par, index, cp, cc)) return false; // invalid child
        if (std::memcmp(cp.data(), w.ki, 32) != 0 || std::memcmp(cc.data(), w.irp, 32) != 0) return false;
    }
    return true;
}

//! seg-2 control columns for the 4-block CKD layout. Populates the SAME selectors
//! BuildControls does (so EmitConstraints is reused verbatim), but for s0..s3 in
//! the b4..b7 CKD roles: NO master/seed block, NO byte-shift (selBShift off), and
//! KPAR/CPAR held from row 0 (selRegHold everywhere, selRegZero/Anchor never).
void BuildSeg2Controls(const Seg2Plan& p, TraceCols& ctrl)
{
    ctrl.assign(NUM_CTRL, std::vector<Fp>(S2_N, Fp::Zero()));
    for (uint32_t b = 0; b < S2_NBLOCKS; ++b) {
        for (uint32_t t = 0; t < ROWS; ++t) {
            const uint32_t r = b * ROWS + t;
            const bool round = t < ROUNDS;
            const bool isDecomp = (b == 1) && t >= 80 && t <= 87; // s1.Hout -> s3 msg handoff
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
            // CT_SELW0 never fires (no private master seed block).
            if (t == 0) ctrl[CT_SELROW0][r] = Fp::One();
            if (t >= 80) ctrl[CT_SELGAPZERO][r] = Fp::One();
            if (t <= 126) ctrl[CT_SELNOTBLOCKLAST][r] = Fp::One();
            if (t == 79) ctrl[CT_SELFF][r] = Fp::One();
            else ctrl[CT_SELNOTFF][r] = Fp::One();
            if (t <= 78) ctrl[CT_SELHOUTZERO][r] = Fp::One();
            const bool shiftHout = (b == 1) && t >= 80 && t <= 86; // only the s1 digest handoff shifts
            if (shiftHout) ctrl[CT_SELHOUTSHIFT][r] = Fp::One();
            else if (t >= 79 && t <= 126) ctrl[CT_SELHOUTHOLD][r] = Fp::One();
            if (isDecomp) ctrl[CT_SELDECOMP][r] = Fp::One();
            const bool loadA0 = (b == 1) && t >= 80 && t <= 87;
            const bool consShiftA = (b == 3) && t <= 6;
            if (loadA0) ctrl[CT_SELLOADA0][r] = Fp::One();
            if (b == 3 && t <= 7) ctrl[CT_SELCONSA][r] = Fp::One();
            if (consShiftA) ctrl[CT_SELCONSSHIFTA][r] = Fp::One();
            if (r <= S2_N - 2 && !loadA0 && !consShiftA) ctrl[CT_SELHOLDA][r] = Fp::One();
            if (t >= 81) ctrl[CT_SELGAPBANK01][r] = Fp::One();
            if (t >= 80 && !isDecomp) ctrl[CT_SELGAPBANK6][r] = Fp::One();
            if (r == S2_ROW_CHILD) ctrl[CT_SELMODN][r] = Fp::One();
            else ctrl[CT_SELNOTMODN][r] = Fp::One();
            ctrl[CT_INDEXVAL][r] = Fp(p.index); // referenced only under selBShift (off): inert
            // ---- CKD register + key-load + chaining selectors ----
            // KPAR/CPAR held constant from row 0 (direct witness anchor): selRegHold
            // everywhere; selRegZero/selRegAnchor never (no master node).
            if (r <= S2_N - 2) ctrl[CT_SELREGHOLD][r] = Fp::One();
            if (r == S2_ROW_CHAIN0 || r == S2_ROW_CHAIN2) ctrl[CT_SELCHAIN][r] = Fp::One();
            if (r == S2_ROW_CHAIN0 + 1 || r == S2_ROW_CHAIN2 + 1) ctrl[CT_SELCHAINRANGE][r] = Fp::One();
            if ((b == 0 || b == 2) && t < 4) ctrl[CT_SELCPAR0 + t][r] = Fp::One();
            if (b == 0 && t < 4) ctrl[CT_SELIPADKEY][r] = Fp::One();
            if (b == 2 && t < 4) ctrl[CT_SELOPADKEY][r] = Fp::One();
            // selBShift never fires (message is fully public): selNotBShift every row.
            ctrl[CT_SELNOTBSHIFT][r] = Fp::One();
        }
    }
}

//! Build the seg-2 committed trace (CKD_NUM_COLUMNS x 512). Reuses the hardened master circuit's per-block
//! SHA fill verbatim; block roles are the b4..b7 CKD roles (s0/s2 key-load, s1
//! chained data, s3 chained digest). KPAR/CPAR held from row 0; add-with-reduce +
//! REPOINTED mod-n over k_i on S2_ROW_CHILD; NO byte-shift. Fail-closed.
bool BuildSeg2Trace(const Seg2Witness& wp, TraceCols& trace)
{
    trace.assign(CKD_NUM_COLUMNS, std::vector<Fp>(S2_N, Fp::Zero()));

    for (uint32_t b = 0; b < S2_NBLOCKS; ++b) {
        const BlockData& blk = wp.blk[b];
        uint64_t s[8];
        for (int i = 0; i < 8; ++i) s[i] = blk.Hin[i];

        for (uint32_t t = 0; t < ROUNDS; ++t) {
            const uint32_t row = b * ROWS + t;
            const uint64_t a = s[0], bb = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];

            const uint64_t ISvals[8] = {a, bb, c, d, e, f, g, h};
            for (uint32_t w = 0; w < 8; ++w)
                for (uint32_t l = 0; l < HB; ++l)
                    trace[COL_IS + w * HB + l][row] = Fp(LimbOf(ISvals[w], l));

            const uint64_t bankWord[6] = {a, bb, c, e, f, g};
            for (uint32_t bk = 0; bk < 6; ++bk)
                for (uint32_t i = 0; i < WB; ++i)
                    trace[COL_BITS + bk * WB + i][row] = Fp((bankWord[bk] >> i) & 1);
            uint64_t bank6v = 0, bank7v = 0;
            if (t >= 16) { bank6v = blk.W[t - 2]; bank7v = blk.W[t - 15]; }
            // chained-Hin d/h range binding: s1/s3 (chained) decompose Hin[3]/Hin[7].
            if (t == 0 && (b == 1 || b == 3)) { bank6v = blk.Hin[3]; bank7v = blk.Hin[7]; }
            // CPAR-sourced ipad/opad key load: s0/s2 rounds 0..3, bank6 = c_par word t.
            if ((b == 0 || b == 2) && t < 4) bank6v = ReadBE64(wp.cpar + 8 * t);
            for (uint32_t i = 0; i < WB; ++i) {
                trace[COL_BITS + 6 * WB + i][row] = Fp((bank6v >> i) & 1);
                trace[COL_BITS + 7 * WB + i][row] = Fp((bank7v >> i) & 1);
            }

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
                    if (cout > 7) return false;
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

            for (uint32_t j = 0; j <= 16; ++j) {
                const uint64_t wv = (j <= t) ? blk.W[t - j] : 0;
                for (uint32_t l = 0; l < HB; ++l)
                    trace[COL_WIN + j * HB + l][row] = Fp(LimbOf(wv, l));
            }
        }
        if (std::memcmp(s, blk.fs, sizeof(s)) != 0) return false;

        for (uint32_t t = 0; t < ROWS; ++t)
            for (uint32_t w = 0; w < 8; ++w)
                for (uint32_t l = 0; l < HB; ++l)
                    trace[COL_HBUS + w * HB + l][b * ROWS + t] = Fp(LimbOf(blk.Hin[w], l));

        {
            const uint32_t row79 = b * ROWS + 79;
            for (uint32_t w = 0; w < 8; ++w) {
                const uint64_t sum_lo = (blk.Hin[w] & 0xFFFFFFFFULL) + (blk.fs[w] & 0xFFFFFFFFULL);
                const uint64_t c_lo = sum_lo >> 32;
                const uint64_t sum_hi = (blk.Hin[w] >> 32) + (blk.fs[w] >> 32) + c_lo;
                const uint64_t c_hi = (sum_hi >> 32) & 1;
                if (c_lo > 1) return false;
                trace[COL_FFC + w * HB + 0][row79] = Fp(static_cast<uint32_t>(c_lo));
                trace[COL_FFC + w * HB + 1][row79] = Fp(static_cast<uint32_t>(c_hi));
                if (((sum_lo & 0xFFFFFFFFULL) | ((sum_hi & 0xFFFFFFFFULL) << 32)) != blk.Hout[w]) return false;
            }
        }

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
                const bool shifted = (b == 1 && prev >= 80 && prev <= 86);
                if (shifted) {
                    for (int j = 0; j < 7; ++j) cur8[j] = cur8[j + 1];
                    cur8[7] = 0;
                }
                write_hout(t);
            }
        }

        {
            const uint32_t row80 = b * ROWS + 80;
            for (uint32_t i = 0; i < WB; ++i) {
                trace[COL_BITS + 0 * WB + i][row80] = Fp((blk.fs[0] >> i) & 1);
                trace[COL_BITS + 1 * WB + i][row80] = Fp((blk.fs[4] >> i) & 1);
            }
            for (uint32_t t = 80; t < ROWS; ++t) {
                const bool decomp = (b == 1) && t >= 80 && t <= 87;
                if (!decomp) continue;
                const uint64_t wv = blk.Hout[t - 80];
                for (uint32_t i = 0; i < WB; ++i)
                    trace[COL_BITS + 6 * WB + i][b * ROWS + t] = Fp((wv >> i) & 1);
            }
        }
    }

    // ---- MBUSA identity bus (s1.Hout -> s3 message words) ----
    {
        uint64_t A[8] = {0};
        for (uint32_t r = 0; r < S2_N; ++r) {
            const uint32_t b = r / ROWS, t = r % ROWS;
            for (uint32_t w = 0; w < 8; ++w)
                for (uint32_t l = 0; l < HB; ++l)
                    trace[COL_MBUSA + w * HB + l][r] = Fp(LimbOf(A[w], l));
            const bool loadA0 = (b == 1) && t >= 80 && t <= 87;
            const bool consShiftA = (b == 3) && t <= 6;
            if (loadA0) {
                const uint64_t front = wp.blk[b].Hout[t - 80];
                for (int j = 0; j < 7; ++j) A[j] = A[j + 1];
                A[7] = front;
            } else if (consShiftA) {
                for (int j = 0; j < 7; ++j) A[j] = A[j + 1];
                A[7] = 0;
            }
        }
        memory_cleanse(A, sizeof(A));
    }

    // ---- KPAR/CPAR private registers: held constant = k_par/c_par on ALL rows
    //      (direct-witness anchor at row 0, selRegHold everywhere). ----
    for (uint32_t r = 0; r < S2_N; ++r)
        for (uint32_t w = 0; w < 4; ++w)
            for (uint32_t l = 0; l < HB; ++l) {
                trace[COL_KPAR + w * HB + l][r] = Fp(LimbOf(ReadBE64(wp.kpar + 8 * w), l));
                trace[COL_CPAR + w * HB + l][r] = Fp(LimbOf(ReadBE64(wp.cpar + 8 * w), l));
            }
    // LO8/LO8CR stay inert 0 (byte-shift dropped; selNotBShift zeros them).

    // ---- add-with-reduce + the REPOINTED mod-n gadget, on S2_ROW_CHILD ----
    {
        uint32_t ilp_l[8], kp_l[8];
        for (uint32_t k = 0; k < 8; ++k) {
            const uint32_t w = k / 2, l = (k % 2 == 0) ? 1u : 0u;
            ilp_l[k] = static_cast<uint32_t>(trace[COL_HOUT + w * HB + l][S2_ROW_CHILD].m_val);
            kp_l[k] = static_cast<uint32_t>(trace[COL_KPAR + w * HB + l][S2_ROW_CHILD].m_val);
        }
        ReduceWitness rw;
        ComputeReduceWitness(ilp_l, kp_l, rw);
        auto crumbs = [&](uint32_t base, uint32_t k, uint32_t val) {
            for (uint32_t j = 0; j < 16; ++j) trace[base + k * 16 + j][S2_ROW_CHILD] = Fp((val >> (2 * j)) & 3);
        };
        for (uint32_t k = 0; k < 8; ++k) {
            trace[COL_C2_SUM + k][S2_ROW_CHILD] = Fp(rw.s[k]);   crumbs(COL_C2_SUMCR, k, rw.s[k]);
            trace[COL_C2_SCAR + k][S2_ROW_CHILD] = Fp(rw.scar[k]);
            trace[COL_C2_SDIF + k][S2_ROW_CHILD] = Fp(rw.sdif[k]); crumbs(COL_C2_SDCR, k, rw.sdif[k]);
            trace[COL_C2_SBOR + k][S2_ROW_CHILD] = Fp(rw.sbor[k]);
            trace[COL_C2_KI + k][S2_ROW_CHILD] = Fp(rw.ki[k]);
            trace[COL_C2_KBOR + k][S2_ROW_CHILD] = Fp(rw.kbor[k]);
            trace[COL_C2_ILDF + k][S2_ROW_CHILD] = Fp(rw.ildf[k]); crumbs(COL_C2_ILDCR, k, rw.ildf[k]);
            trace[COL_C2_ILBOR + k][S2_ROW_CHILD] = Fp(rw.ilbor[k]);
        }
        trace[COL_C2_GE][S2_ROW_CHILD] = Fp(rw.ge);
        ModNWitness mw;
        ComputeModNWitness(rw.ki, mw);
        for (uint32_t k = 0; k < 8; ++k) {
            for (uint32_t j = 0; j < 16; ++j) {
                trace[COL_ILCR + k * 16 + j][S2_ROW_CHILD] = Fp((rw.ki[k] >> (2 * j)) & 3);
                trace[COL_NDCR + k * 16 + j][S2_ROW_CHILD] = Fp((mw.diff[k] >> (2 * j)) & 3);
            }
            trace[COL_NDIFF + k][S2_ROW_CHILD] = Fp(mw.diff[k]);
            trace[COL_NBOR + k][S2_ROW_CHILD] = Fp(mw.bor[k]);
        }
        trace[COL_NINV + 0][S2_ROW_CHILD] = mw.sinv; // NINV[1..7] stay 0
    }
    return true;
}

std::vector<BoundaryPoint> BuildSeg2Boundary(const Seg2Plan& p, const Seg2Witness& w)
{
    std::vector<BoundaryPoint> out;
    const Fp one = Fp::One();
    // 1. Public Hin pins: IS(row 0) of s0, s2 (the CKD ipad/opad key blocks, Hin=IV).
    for (uint32_t b = 0; b < S2_NBLOCKS; ++b) {
        if (!p.has_hin_pin[b]) continue;
        for (uint32_t wd = 0; wd < 8; ++wd)
            for (uint32_t l = 0; l < HB; ++l)
                out.push_back({b * ROWS, COL_IS + wd * HB + l, Fp(LimbOf(p.hin_pin[b][wd], l)), one});
    }
    // 2. I_R' (child chain code): s3.Hout words 4..7 on the held HOUT bus at child row.
    for (uint32_t wd = 4; wd < 8; ++wd) {
        const uint64_t word = ReadBE64(w.irp + 8 * (wd - 4));
        for (uint32_t l = 0; l < HB; ++l)
            out.push_back({S2_ROW_CHILD, COL_HOUT + wd * HB + l, Fp(LimbOf(word, l)), one});
    }
    // 3. k_i (child private key): the add-with-reduce OUTPUT limbs (MSB-first).
    for (uint32_t j = 0; j < 8; ++j) {
        const uint64_t word = ReadBE64(w.ki + 8 * (j / 2));
        const uint32_t limb = (j % 2 == 0) ? static_cast<uint32_t>(word >> 32)
                                           : static_cast<uint32_t>(word & 0xFFFFFFFFu);
        out.push_back({S2_ROW_CHILD, COL_C2_KI + j, Fp(limb), one});
    }
    // 3b. repointed mod-n final borrow == 1  <=>  parse256(k_i) < n.
    out.push_back({S2_ROW_CHILD, COL_NBOR + 0, one, one});
    // 3c. I_L' < n derivation gate: the raw-left borrow final == 1.
    out.push_back({S2_ROW_CHILD, COL_C2_ILBOR + 0, one, one});
    // 4. Row-0 bus zero (hold anchor until the s1 gap loads it).
    for (uint32_t c = 0; c < 16; ++c) out.push_back({0, COL_MBUSA + c, Fp::Zero(), one});
    // 5. KPAR/CPAR direct-witness anchor at row 0 (native pin of the parent
    //    scalars; at STARK-prove these become blinded lanes bound instead via the
    //    C_k gadget + the add-with-reduce — see the header).
    for (uint32_t wd = 0; wd < 4; ++wd)
        for (uint32_t l = 0; l < HB; ++l) {
            out.push_back({0, COL_KPAR + wd * HB + l, Fp(LimbOf(ReadBE64(w.kpar + 8 * wd), l)), one});
            out.push_back({0, COL_CPAR + wd * HB + l, Fp(LimbOf(ReadBE64(w.cpar + 8 * wd), l)), one});
        }
    return out;
}

//! Native self-check of every constraint over the seg-2 trace (reuses the SAME
//! EmitConstraints / CheckVisitor; only N differs).
bool CheckSeg2Trace(const TraceCols& trace, const TraceCols& ctrl,
                    const std::vector<BoundaryPoint>& boundary)
{
    std::vector<Fp> cur(CKD_NUM_COLUMNS), nxt(CKD_NUM_COLUMNS), ctv(NUM_CTRL);
    for (uint32_t r = 0; r < S2_N; ++r) {
        const uint32_t rn = (r + 1) % S2_N;
        for (uint32_t c = 0; c < CKD_NUM_COLUMNS; ++c) { cur[c] = trace[c][r]; nxt[c] = trace[c][rn]; }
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

//! serP feed evidence: the s1 data-block message words the SHA core consumed
//! (WIN[0] at s1 rounds 0..15) recompose to serP(P) || ser32(index) || SHA pad.
bool Seg2SerpMsgBound(const TraceCols& trace, const Seg2Plan& p)
{
    for (uint32_t t = 0; t < 16; ++t) {
        const uint32_t row = 1 * ROWS + t; // s1 round t: WIN[0] holds M_t
        const uint64_t lo = static_cast<uint64_t>(trace[COL_WIN + 0][row].m_val);
        const uint64_t hi = static_cast<uint64_t>(trace[COL_WIN + 1][row].m_val);
        const uint64_t word = lo | (hi << 32);
        if (word != p.wval[1][t]) return false;
    }
    return true;
}

//! C_k input-binding: the existing gadget's row-0 rate lanes (pack8_BE of the
//! committed scalar) equal pack8_BE of the seg-2 KPAR register at the child row.
bool Seg2CkInputBound(const TraceCols& trace, const std::array<stark::Fp, 8>& input_lanes)
{
    for (uint32_t w = 0; w < 4; ++w) {
        // BE limb 2w = high half of word w = KPAR(w,1); BE limb 2w+1 = low half = KPAR(w,0).
        if (input_lanes[2 * w] != trace[COL_KPAR + w * HB + 1][S2_ROW_CHILD]) return false;
        if (input_lanes[2 * w + 1] != trace[COL_KPAR + w * HB + 0][S2_ROW_CHILD]) return false;
    }
    return true;
}

bool BuildSeg2Full(std::span<const unsigned char> k_par, std::span<const unsigned char> c_par,
                   uint32_t index, Seg2Plan& plan, Seg2Witness& wit, TraceCols& ctrl,
                   TraceCols& trace, std::vector<BoundaryPoint>& bnd)
{
    if (k_par.size() != 32 || c_par.size() != 32 || (index & 0x80000000u)) return false;
    unsigned char serp[33];
    {
        eccomplete::AffinePoint P;
        if (!eccomplete::ScalarMulG(k_par, P)) return false;
        const auto s = eccomplete::SerpCompressed(P);
        std::memcpy(serp, s.data(), 33);
    }
    if (!BuildSeg2Plan(index, serp, plan)) return false;
    if (!BuildSeg2Witness(k_par, c_par, index, plan, wit)) return false;
    BuildSeg2Controls(plan, ctrl);
    if (!BuildSeg2Trace(wit, trace)) return false;
    bnd = BuildSeg2Boundary(plan, wit);
    return true;
}

// ============================================================================
// The seg-2H WITNESSED-PARENT HARDENED CKD/HMAC AIR (native, additive).
//
// The HARDENED analog of seg-2: the SAME 4-block (512-row) CKD HMAC over
// the SAME committed column layout / EmitConstraints, block roles s0..s3 = the hardened master circuit's
// b4..b7, EXCEPT the s1 data block is 0x00||k_par||index (words 0..4 PRIVATE,
// byte-shift-bound to the KPAR register) instead of the fully-public serP(P)||index.
// k_par/c_par are direct held-register witnesses (anchored at row 0) — NO seed /
// master node. BuildSeg2Trace / BuildSeg2Boundary / BuildSeg2Controls / EmitConstraints
// are reused VERBATIM (index-agnostic; they fill from the witness blocks + the plan's
// wpub map); the ONLY hardened additions are the private-s1 plan, the selBShift patch
// on row 132, the LO8/LO8CR byte-shift overlay on row 132, and BOTH-ends C_k. This is
// the middle-step circuit the chain verifier chains for m/84' -> m/84'/0' -> m/84'/0'/0'.
// ============================================================================

constexpr uint32_t S2H_ROW_BSHIFT = 1 * ROWS + 4; // 132 (s1 round 4: the byte-shift row)
static_assert(S2H_ROW_BSHIFT == 132, "seg-2H byte-shift row is s1 round 4");

//! seg-2H hardened plan: IDENTICAL to seg-2's key/opad/digest blocks, but the s1
//! data block is 0x00||k_par||index (words 0..4 PRIVATE, byte-shift-bound; words
//! 5..14 = 0, word 15 = (128+37)*8 = 1320 PUBLIC), and the index is HARDENED. Cannot
//! use BuildSeg2Plan (it rejects hardened indices and fills the public serP data).
bool BuildSeg2hPlan(uint32_t index, Seg2Plan& p)
{
    if ((index & 0x80000000u) == 0) return false; // hardened index only
    p.index = index;
    // s0 (inner ipad key): words 0..3 = c_par^0x36 PRIVATE (key-load), 4..15 PUBLIC; Hin = IV.
    for (uint32_t w = 4; w < 16; ++w) { p.wpub[0][w] = true; p.wval[0][w] = XPAD_I; }
    p.has_hin_pin[0] = true;
    for (int i = 0; i < 8; ++i) p.hin_pin[0][i] = IV512[i];
    // s1 (HARDENED data): 0x00||k_par||index (37B). Words 0..4 PRIVATE (byte-shift-
    // bound to KPAR + the index); words 5..14 = 0, word 15 = 1320 PUBLIC. Hin = s0.Hout.
    for (uint32_t w = 5; w < 16; ++w) {
        p.wpub[1][w] = true;
        p.wval[1][w] = (w == 15) ? static_cast<uint64_t>((128 + S2_MSG_BYTES) * 8) : 0; // 1320
    }
    // s2 (outer opad key): words 0..3 = c_par^0x5c PRIVATE, 4..15 PUBLIC; Hin = IV.
    for (uint32_t w = 4; w < 16; ++w) { p.wpub[2][w] = true; p.wval[2][w] = XPAD_O; }
    p.has_hin_pin[2] = true;
    for (int i = 0; i < 8; ++i) p.hin_pin[2][i] = IV512[i];
    // s3 (outer digest): words 0..7 = s1.Hout (bus-fed) PRIVATE, 8..15 PUBLIC.
    for (uint32_t w = 8; w < 16; ++w) {
        p.wpub[3][w] = true;
        p.wval[3][w] = (w == 8) ? (0x80ULL << 56) : (w == 15 ? 1536ULL : 0ULL);
    }
    return true;
}

//! seg-2H witness — the 4 CKD blocks with the HARDENED 0x00||k_par||index data
//! block. Cross-checked against the INDEPENDENT CHMAC_SHA512 oracle for I', then the
//! shared add-with-reduce for k_i, fail-closed on the invalid-child rule (I_L' >= n
//! or k_i == 0). NO seed / serP: the seed-based DeriveBip32Path libsecp lock is the
//! CALLER's (this path is witnessed-parent). Reuses the Seg2Witness struct.
bool BuildSeg2hWitness(std::span<const unsigned char> k_par, std::span<const unsigned char> c_par,
                       uint32_t index, const Seg2Plan& p, Seg2Witness& w)
{
    if (k_par.size() != 32 || c_par.size() != 32) return false;
    if ((index & 0x80000000u) == 0) return false; // hardened only
    std::memcpy(w.kpar, k_par.data(), 32);
    std::memcpy(w.cpar, c_par.data(), 32);
    w.index = index;
    std::memset(w.serp, 0, sizeof(w.serp)); // unused in the hardened path

    // s0: inner ipad key block — words 0..3 = c_par^ipad, 4..15 = ipad. Hin = IV.
    for (uint32_t j = 0; j < 4; ++j) w.blk[0].M[j] = ReadBE64(w.cpar + 8 * j) ^ XPAD_I;
    for (uint32_t j = 4; j < 16; ++j) w.blk[0].M[j] = p.wval[0][j];
    for (int i = 0; i < 8; ++i) w.blk[0].Hin[i] = IV512[i];
    RunBlock(w.blk[0]);

    // s1: HARDENED data block 0x00||k_par||index; Hin = s0.Hout (private chain).
    {
        unsigned char buf[128] = {0};
        buf[0] = 0x00;
        std::memcpy(buf + 1, w.kpar, 32); // k_par
        buf[33] = static_cast<unsigned char>(index >> 24);
        buf[34] = static_cast<unsigned char>(index >> 16);
        buf[35] = static_cast<unsigned char>(index >> 8);
        buf[36] = static_cast<unsigned char>(index);
        buf[37] = 0x80;
        WriteBE64(buf + 120, static_cast<uint64_t>(128 + S2_MSG_BYTES) * 8); // 1320
        for (uint32_t j = 0; j < 16; ++j) w.blk[1].M[j] = ReadBE64(buf + 8 * j);
        memory_cleanse(buf, sizeof(buf));
    }
    for (int i = 0; i < 8; ++i) w.blk[1].Hin[i] = w.blk[0].Hout[i];
    RunBlock(w.blk[1]); // s1.Hout = CKD inner HMAC digest

    // s2: outer opad key block — words 0..3 = c_par^opad, 4..15 = opad. Hin = IV.
    for (uint32_t j = 0; j < 4; ++j) w.blk[2].M[j] = ReadBE64(w.cpar + 8 * j) ^ XPAD_O;
    for (uint32_t j = 4; j < 16; ++j) w.blk[2].M[j] = p.wval[2][j];
    for (int i = 0; i < 8; ++i) w.blk[2].Hin[i] = IV512[i];
    RunBlock(w.blk[2]);

    // s3: outer digest — words 0..7 = s1.Hout, 8..15 = pad. Hin = s2.Hout.
    for (uint32_t j = 0; j < 8; ++j) w.blk[3].M[j] = w.blk[1].Hout[j];
    for (uint32_t j = 8; j < 16; ++j) w.blk[3].M[j] = p.wval[3][j];
    for (int i = 0; i < 8; ++i) w.blk[3].Hin[i] = w.blk[2].Hout[i];
    RunBlock(w.blk[3]); // s3.Hout = I' = I_L' || I_R'

    for (int m = 0; m < 4; ++m) WriteBE64(w.ilp + 8 * m, w.blk[3].Hout[m]);
    for (int m = 0; m < 4; ++m) WriteBE64(w.irp + 8 * m, w.blk[3].Hout[4 + m]);

    // plan public-word cross-check (fail-closed).
    for (uint32_t b = 0; b < S2_NBLOCKS; ++b)
        for (uint32_t j = 0; j < 16; ++j)
            if (p.wpub[b][j] && w.blk[b].M[j] != p.wval[b][j]) return false;

    // INDEPENDENT oracle: I' = HMAC-SHA512(c_par, 0x00||k_par||ser32(index)) via
    // crypto/hmac_sha512 (never the trace builder / a self-oracle).
    {
        unsigned char msg[S2_MSG_BYTES];
        msg[0] = 0x00;
        std::memcpy(msg + 1, w.kpar, 32);
        msg[33] = static_cast<unsigned char>(index >> 24);
        msg[34] = static_cast<unsigned char>(index >> 16);
        msg[35] = static_cast<unsigned char>(index >> 8);
        msg[36] = static_cast<unsigned char>(index);
        unsigned char native[64];
        CHMAC_SHA512{w.cpar, 32}.Write(msg, sizeof(msg)).Finalize(native);
        const bool same = std::memcmp(native, w.ilp, 32) == 0 && std::memcmp(native + 32, w.irp, 32) == 0;
        memory_cleanse(msg, sizeof(msg));
        memory_cleanse(native, sizeof(native));
        if (!same) return false;
    }

    // add-with-reduce k_i = (parse256(I_L') + k_par) mod n (the SAME borrow/carry
    // logic the trace proves), fail-closed on the invalid-child rule.
    {
        uint32_t ilp_l[8], kp_l[8];
        for (uint32_t k = 0; k < 8; ++k) {
            const uint64_t wi = ReadBE64(w.ilp + 8 * (k / 2));
            const uint64_t wk = ReadBE64(w.kpar + 8 * (k / 2));
            ilp_l[k] = (k % 2 == 0) ? static_cast<uint32_t>(wi >> 32) : static_cast<uint32_t>(wi & 0xFFFFFFFFu);
            kp_l[k]  = (k % 2 == 0) ? static_cast<uint32_t>(wk >> 32) : static_cast<uint32_t>(wk & 0xFFFFFFFFu);
        }
        ReduceWitness rw;
        ComputeReduceWitness(ilp_l, kp_l, rw);
        if (rw.ilbor[0] != 1) return false; // I_L' >= n -> invalid child (the in-circuit ILBOR[0] pin)
        for (uint32_t k = 0; k < 8; ++k) {
            w.ki[4 * k + 0] = static_cast<unsigned char>(rw.ki[k] >> 24);
            w.ki[4 * k + 1] = static_cast<unsigned char>(rw.ki[k] >> 16);
            w.ki[4 * k + 2] = static_cast<unsigned char>(rw.ki[k] >> 8);
            w.ki[4 * k + 3] = static_cast<unsigned char>(rw.ki[k]);
        }
        ModNWitness mw;
        ComputeModNWitness(rw.ki, mw);
        if (!mw.nonzero) return false; // k_i == 0 -> invalid child (the in-circuit NBOR/NINV nonzero)
    }
    return true;
}

//! seg-2H controls: the seg-2 controls REUSED VERBATIM (index-agnostic; s1 words
//! 0..4 are already private via the plan's wpub map, CT_INDEXVAL is already
//! Fp(p.index)), then the ONE hardened change — fire the hardened master circuit's byte-shift gadget H5 on
//! s1 round 4 (row 132), mirroring the hardened master circuit's selBShift at ROW_BSHIFT.
void BuildSeg2hControls(const Seg2Plan& p, TraceCols& ctrl)
{
    BuildSeg2Controls(p, ctrl); // VERBATIM reuse
    ctrl[CT_SELBSHIFT][S2H_ROW_BSHIFT] = Fp::One();
    ctrl[CT_SELNOTBSHIFT][S2H_ROW_BSHIFT] = Fp::Zero();
}

//! seg-2H trace: the seg-2 trace REUSED VERBATIM (fills the 4-block SHA core from the
//! hardened witness blocks + KPAR/CPAR held from row 0 + add-with-reduce + mod-n),
//! then the byte-shift LO8/LO8CR witnesses OVERLAID on row 132 (seg-2 leaves them
//! inert 0). lo8_k = KPAR word k & 0xFF as base-4 crumbs — the hardened master circuit BuildTrace verbatim,
//! sourced from the WITNESSED k_par register.
bool BuildSeg2hTrace(const Seg2Witness& wp, TraceCols& trace)
{
    if (!BuildSeg2Trace(wp, trace)) return false; // VERBATIM reuse
    for (uint32_t k = 0; k < 4; ++k) {
        const uint32_t lo8 = static_cast<uint32_t>(ReadBE64(wp.kpar + 8 * k) & 0xFFu);
        trace[COL_LO8 + k][S2H_ROW_BSHIFT] = Fp(lo8);
        for (uint32_t j = 0; j < 4; ++j)
            trace[COL_LO8CR + k * 4 + j][S2H_ROW_BSHIFT] = Fp((lo8 >> (2 * j)) & 3);
    }
    return true;
}

bool BuildSeg2hFull(std::span<const unsigned char> k_par, std::span<const unsigned char> c_par,
                    uint32_t index, Seg2Plan& plan, Seg2Witness& wit, TraceCols& ctrl,
                    TraceCols& trace, std::vector<BoundaryPoint>& bnd)
{
    if (k_par.size() != 32 || c_par.size() != 32 || (index & 0x80000000u) == 0) return false;
    if (!BuildSeg2hPlan(index, plan)) return false;
    if (!BuildSeg2hWitness(k_par, c_par, index, plan, wit)) return false;
    BuildSeg2hControls(plan, ctrl);
    if (!BuildSeg2hTrace(wit, trace)) return false;
    bnd = BuildSeg2Boundary(plan, wit); // VERBATIM reuse (identical pins: I_R'/k_i/mod-n/KPAR)
    return true;
}

//! CHILD-end C_k input-binding (LIVE WIRE): the existing gadget's row-0 rate lanes
//! equal the seg-2H child OUTPUT register COL_C2_KI (k_i, MSB-first 32-bit limbs) at
//! the child row. Mirrors the chain verifier's HardenedKiCkInputBound, at S2_ROW_CHILD (464).
bool Seg2hKiCkInputBound(const TraceCols& trace, const std::array<stark::Fp, 8>& input_lanes)
{
    for (uint32_t k = 0; k < 8; ++k)
        if (input_lanes[k] != trace[COL_C2_KI + k][S2_ROW_CHILD]) return false;
    return true;
}

//! byte-shift message evidence: the s1 data-block message words the SHA core consumed
//! (WIN[0] at s1 rounds 0..15) recompose to 0x00||k_par||ser32(index) || SHA pad — the
//! HARDENED analog of Seg2SerpMsgBound.
bool Seg2hHardMsgBound(const TraceCols& trace, std::span<const unsigned char> k_par, uint32_t index)
{
    unsigned char buf[128] = {0};
    buf[0] = 0x00;
    std::memcpy(buf + 1, k_par.data(), 32);
    buf[33] = static_cast<unsigned char>(index >> 24);
    buf[34] = static_cast<unsigned char>(index >> 16);
    buf[35] = static_cast<unsigned char>(index >> 8);
    buf[36] = static_cast<unsigned char>(index);
    buf[37] = 0x80;
    WriteBE64(buf + 120, static_cast<uint64_t>(128 + S2_MSG_BYTES) * 8);
    bool ok = true;
    for (uint32_t t = 0; t < 16; ++t) {
        const uint32_t row = 1 * ROWS + t; // s1 round t: WIN[0] holds M_t
        const uint64_t lo = static_cast<uint64_t>(trace[COL_WIN + 0][row].m_val);
        const uint64_t hi = static_cast<uint64_t>(trace[COL_WIN + 1][row].m_val);
        if ((lo | (hi << 32)) != ReadBE64(buf + 8 * t)) ok = false;
    }
    memory_cleanse(buf, sizeof(buf));
    return ok;
}

} // namespace

Seg2NativeResult SelfCheckSeg2NonHardened_TESTONLY(std::span<const unsigned char> k_par32,
                                                   std::span<const unsigned char> c_par32,
                                                   uint32_t index)
{
    Seg2NativeResult out{};
    out.rows = S2_N;
    out.columns = CKD_NUM_COLUMNS;
    if (k_par32.size() != 32 || c_par32.size() != 32 || (index & 0x80000000u)) return out;

    Seg2Plan plan;
    Seg2Witness wit;
    TraceCols ctrl, trace;
    std::vector<BoundaryPoint> bnd;
    if (!BuildSeg2Full(k_par32, c_par32, index, plan, wit, ctrl, trace, bnd)) return out;
    out.built = true;
    std::copy(wit.ki, wit.ki + 32, out.child_priv.begin());
    std::copy(wit.irp, wit.irp + 32, out.child_chain.begin());
    std::copy(wit.serp, wit.serp + 33, out.serp.begin());

    // (a) native CheckTrace over the 4-block CKD SHA + add-with-reduce + mod-n.
    out.sha_check_passed = CheckSeg2Trace(trace, ctrl, bnd);
    // (b) serP feed binding (the message the SHA core consumed).
    out.serp_msg_bound = Seg2SerpMsgBound(trace, plan);
    // (c) the EXISTING Poseidon C_k gadget over k_par (commit == bind).
    const eccomplete::ScalarCkGadget g = eccomplete::CkGadgetOverScalar(k_par32, k_par32);
    out.ck = g.ck;
    out.ck_rounds_ok = g.built && g.rounds_ok;
    out.ck_output_bound = g.built && g.output_bound;
    out.ck_input_bound = g.built && g.input_bound && Seg2CkInputBound(trace, g.input_lanes);
    // (d) ground truth: journal C_k == ComputeCk(k_par); child == NonHardenedChild.
    out.ck_matches_ref = g.built && (out.ck == eccomplete::ComputeCk(k_par32));
    {
        std::array<unsigned char, 32> cp, cc;
        out.child_locked = eccomplete::NonHardenedChild(k_par32, c_par32, index, cp, cc) &&
                           out.child_priv == cp && out.child_chain == cc;
    }
    return out;
}

bool Seg2CellMutateRejected_TESTONLY(std::span<const unsigned char> k_par32,
                                     std::span<const unsigned char> c_par32,
                                     uint32_t index, uint32_t row, uint32_t col, uint64_t delta)
{
    if (k_par32.size() != 32 || c_par32.size() != 32 || (index & 0x80000000u)) return false;
    if (row >= S2_N || col >= CKD_NUM_COLUMNS) return false;
    Seg2Plan plan;
    Seg2Witness wit;
    TraceCols ctrl, trace;
    std::vector<BoundaryPoint> bnd;
    if (!BuildSeg2Full(k_par32, c_par32, index, plan, wit, ctrl, trace, bnd)) return false;
    if (!CheckSeg2Trace(trace, ctrl, bnd)) return false; // the honest trace must be valid first
    trace[col][row] = trace[col][row] + Fp(delta);
    return !CheckSeg2Trace(trace, ctrl, bnd); // true == the mutation is rejected
}

Seg2Layout Seg2Layout_TESTONLY()
{
    return Seg2Layout{S2_N, CKD_NUM_COLUMNS, S2_ROW_CHILD, COL_C2_KI, 1 * ROWS, COL_WIN};
}

// ===========================================================================
// seg-2H public API — the witnessed-parent HARDENED CKD native self-check +
// negatives (see the ckd_air.h header block for the full design).
// ===========================================================================

Seg2hNativeResult SelfCheckSeg2hHardened_TESTONLY(std::span<const unsigned char> k_par32,
                                                  std::span<const unsigned char> c_par32,
                                                  uint32_t index)
{
    Seg2hNativeResult out{};
    out.rows = S2_N;
    out.columns = CKD_NUM_COLUMNS;
    if (k_par32.size() != 32 || c_par32.size() != 32 || (index & 0x80000000u) == 0) return out;

    Seg2Plan plan;
    Seg2Witness wit;
    TraceCols ctrl, trace;
    std::vector<BoundaryPoint> bnd;
    if (!BuildSeg2hFull(k_par32, c_par32, index, plan, wit, ctrl, trace, bnd)) return out;
    out.built = true;
    out.child_derived = true; // BuildSeg2hWitness held the HMAC oracle + invalid-child rule
    std::copy(wit.ki, wit.ki + 32, out.child_priv.begin());
    std::copy(wit.irp, wit.irp + 32, out.child_chain.begin());
    std::copy(wit.kpar, wit.kpar + 32, out.k_par.begin());

    // (a) native CheckTrace over the 4-block hardened CKD SHA + byte-shift + add-
    //     with-reduce + REPOINTED mod-n (reuses the seg-2 CheckSeg2Trace verbatim).
    out.sha_check_passed = CheckSeg2Trace(trace, ctrl, bnd);
    // (b) byte-shift message evidence: WIN[0] == 0x00||k_par||ser32(index) || pad.
    out.hard_msg_bound = Seg2hHardMsgBound(trace, k_par32, index);

    // (c) PARENT-end C_k over the WITNESSED k_par (COL_KPAR), input-bound to the live
    //     register at the child row (reuses Seg2CkInputBound verbatim). Chains BACK.
    {
        const eccomplete::ScalarCkGadget gp = eccomplete::CkGadgetOverScalar(k_par32, k_par32);
        std::copy(gp.ck.begin(), gp.ck.end(), out.ck_parent.begin());
        out.p_rounds_ok = gp.built && gp.rounds_ok;
        out.p_output_bound = gp.built && gp.output_bound;
        out.p_input_bound = gp.built && gp.input_bound && Seg2CkInputBound(trace, gp.input_lanes);
        out.p_matches_ref = gp.built && (gp.ck == eccomplete::ComputeCk(k_par32));
    }
    // (d) CHILD-end C_k over the child OUTPUT k_i (COL_C2_KI), input-bound to the live
    //     add-with-reduce output (the seg-1/seg-2 chain link). Chains FORWARD.
    {
        std::array<unsigned char, 32> ki{};
        std::copy(wit.ki, wit.ki + 32, ki.begin());
        const eccomplete::ScalarCkGadget gc = eccomplete::CkGadgetOverScalar(ki, ki);
        std::copy(gc.ck.begin(), gc.ck.end(), out.ck_child.begin());
        out.c_rounds_ok = gc.built && gc.rounds_ok;
        out.c_output_bound = gc.built && gc.output_bound;
        out.c_input_bound = gc.built && gc.input_bound && Seg2hKiCkInputBound(trace, gc.input_lanes);
        out.c_matches_ref = gc.built && (gc.ck == eccomplete::ComputeCk(ki));
    }

    for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    return out;
}

bool Seg2hCellMutateRejected_TESTONLY(std::span<const unsigned char> k_par32,
                                      std::span<const unsigned char> c_par32,
                                      uint32_t index, uint32_t row, uint32_t col, uint64_t delta)
{
    if (k_par32.size() != 32 || c_par32.size() != 32 || (index & 0x80000000u) == 0) return false;
    if (row >= S2_N || col >= CKD_NUM_COLUMNS) return false;
    Seg2Plan plan;
    Seg2Witness wit;
    TraceCols ctrl, trace;
    std::vector<BoundaryPoint> bnd;
    if (!BuildSeg2hFull(k_par32, c_par32, index, plan, wit, ctrl, trace, bnd)) return false;
    if (!CheckSeg2Trace(trace, ctrl, bnd)) return false; // the honest trace must be valid first
    trace[col][row] = trace[col][row] + Fp(delta);
    return !CheckSeg2Trace(trace, ctrl, bnd); // true == the mutation is rejected
}

bool Seg2hWrongIndexRejected_TESTONLY(std::span<const unsigned char> k_par32,
                                      std::span<const unsigned char> c_par32,
                                      uint32_t real_index, uint32_t claimed_index)
{
    if (k_par32.size() != 32 || c_par32.size() != 32) return false;
    if ((real_index & 0x80000000u) == 0 || (claimed_index & 0x80000000u) == 0) return false;
    if (real_index == claimed_index) return false; // must differ to be a negative

    // Honest witness / trace / boundary for the REAL index; controls (CT_INDEXVAL)
    // for the CLAIMED index. The hardened master circuit's byte-shift M4 constraint ties WIN[0] to CT_INDEXVAL,
    // so a claimed != real index makes selBShift's residual (real-claimed)*2^24 nonzero.
    Seg2Plan plan_real;
    Seg2Witness wit;
    TraceCols trace;
    std::vector<BoundaryPoint> bnd;
    if (!BuildSeg2hPlan(real_index, plan_real)) return false;
    if (!BuildSeg2hWitness(k_par32, c_par32, real_index, plan_real, wit)) return false;
    if (!BuildSeg2hTrace(wit, trace)) return false;
    bnd = BuildSeg2Boundary(plan_real, wit);

    Seg2Plan plan_claimed;
    if (!BuildSeg2hPlan(claimed_index, plan_claimed)) return false;
    TraceCols ctrl_real, ctrl_claimed;
    BuildSeg2hControls(plan_real, ctrl_real);
    BuildSeg2hControls(plan_claimed, ctrl_claimed);

    const bool honest_ok = CheckSeg2Trace(trace, ctrl_real, bnd);
    const bool claimed_rejects = !CheckSeg2Trace(trace, ctrl_claimed, bnd);
    for (auto& c : trace) memory_cleanse(c.data(), c.size() * sizeof(Fp));
    return honest_ok && claimed_rejects;
}

bool Seg2hDecoupledParentRejected_TESTONLY(std::span<const unsigned char> k_par32,
                                           std::span<const unsigned char> c_par32,
                                           uint32_t index,
                                           std::span<const unsigned char> wrong_parent32)
{
    if (k_par32.size() != 32 || c_par32.size() != 32 || wrong_parent32.size() != 32) return false;
    if ((index & 0x80000000u) == 0) return false;
    Seg2Plan plan;
    Seg2Witness wit;
    TraceCols ctrl, trace;
    std::vector<BoundaryPoint> bnd;
    if (!BuildSeg2hFull(k_par32, c_par32, index, plan, wit, ctrl, trace, bnd)) return false;

    // A parent C_k over a DECOUPLED scalar that is internally consistent (commit ==
    // bind, so the gadget's OWN input_bound is TRUE) — the "free/auxiliary parallel
    // input" attack. The LIVE-WIRE binding to COL_KPAR must catch it.
    const eccomplete::ScalarCkGadget gw =
        eccomplete::CkGadgetOverScalar(wrong_parent32, wrong_parent32);
    const bool self_consistent = gw.built && gw.input_bound;      // the gadget itself accepts it
    const bool live_wire_rejects = !Seg2CkInputBound(trace, gw.input_lanes); // COL_KPAR mismatch
    for (auto& c : trace) memory_cleanse(c.data(), c.size() * sizeof(Fp));
    return self_consistent && live_wire_rejects;
}

Seg2hLayout Seg2hLayout_TESTONLY()
{
    return Seg2hLayout{S2_N, CKD_NUM_COLUMNS, S2_ROW_CHILD, COL_C2_KI,
                       S2H_ROW_BSHIFT, COL_LO8, COL_KPAR};
}

// ===========================================================================
// The seg-2 NON-HARDENED BOTH-ENDS C_k variant: public API (native, additive).
//
// Mirrors SelfCheckSeg2NonHardened_TESTONLY (the parent-only recompute path, LEFT
// BYTE-IDENTICAL) but ALSO materializes the CHILD C_k IN-CIRCUIT over COL_C2_KI via the
// EXISTING Poseidon gadget — the NON-HARDENED analog of seg-2H's child end
// (SelfCheckSeg2hHardened_TESTONLY block (d)). The child C_k this journals is the
// IN-CIRCUIT value the a4d mid-chain boundary consumes, REPLACING the verifier-side
// ComputeCk(child_priv) recompute. See the ckd_air.h block on this variant for the design/soundness.
// ===========================================================================

Seg2BothEndsResult SelfCheckSeg2BothEnds_TESTONLY(std::span<const unsigned char> k_par32,
                                                  std::span<const unsigned char> c_par32,
                                                  uint32_t index)
{
    Seg2BothEndsResult out{};
    out.rows = S2_N;
    out.columns = CKD_NUM_COLUMNS;
    if (k_par32.size() != 32 || c_par32.size() != 32 || (index & 0x80000000u)) return out;

    Seg2Plan plan;
    Seg2Witness wit;
    TraceCols ctrl, trace;
    std::vector<BoundaryPoint> bnd;
    // EXISTING seg-2 build (BuildSeg2Full, byte-for-byte UNCHANGED): the fully-public
    // serP(P)||index data block; add-with-reduce + mod-n write k_i into COL_C2_KI.
    if (!BuildSeg2Full(k_par32, c_par32, index, plan, wit, ctrl, trace, bnd)) return out;
    out.built = true;
    std::copy(wit.ki, wit.ki + 32, out.child_priv.begin());
    std::copy(wit.irp, wit.irp + 32, out.child_chain.begin());
    std::copy(wit.serp, wit.serp + 33, out.serp.begin());

    // (a) native CheckTrace over the 4-block CKD SHA + add-with-reduce + mod-n.
    out.sha_check_passed = CheckSeg2Trace(trace, ctrl, bnd);
    // (b) serP feed binding (the message the SHA core consumed).
    out.serp_msg_bound = Seg2SerpMsgBound(trace, plan);

    // (c) PARENT-end C_k over the k_par register COL_KPAR, input-bound to the live
    //     register at the child row (reuses Seg2CkInputBound VERBATIM). Chains BACK.
    //     IDENTICAL to SelfCheckSeg2NonHardened_TESTONLY's parent binding.
    {
        const eccomplete::ScalarCkGadget gp = eccomplete::CkGadgetOverScalar(k_par32, k_par32);
        std::copy(gp.ck.begin(), gp.ck.end(), out.ck_parent.begin());
        out.p_rounds_ok = gp.built && gp.rounds_ok;
        out.p_output_bound = gp.built && gp.output_bound;
        out.p_input_bound = gp.built && gp.input_bound && Seg2CkInputBound(trace, gp.input_lanes);
        out.p_matches_ref = gp.built && (gp.ck == eccomplete::ComputeCk(k_par32));
    }
    // (d) CHILD-end C_k over the child OUTPUT k_i (COL_C2_KI). CONSTRAINT (i):
    //     child_C_k = ComputeCk(k_i) via the EXISTING gadget IN-CIRCUIT — c_input_bound
    //     ties row-0 rate lanes to the LIVE add-with-reduce output register COL_C2_KI at
    //     S2_ROW_CHILD (Seg2hKiCkInputBound, reused VERBATIM), c_output_bound ties the
    //     gadget output to the journal, c_matches_ref == ComputeCk(k_i). This IS the
    //     mid-chain handoff value; NOT a free witness, NOT a native recompute. Chains FORWARD.
    {
        std::array<unsigned char, 32> ki{};
        std::copy(wit.ki, wit.ki + 32, ki.begin());
        const eccomplete::ScalarCkGadget gc = eccomplete::CkGadgetOverScalar(ki, ki);
        std::copy(gc.ck.begin(), gc.ck.end(), out.ck_child.begin());
        out.c_rounds_ok = gc.built && gc.rounds_ok;
        out.c_output_bound = gc.built && gc.output_bound;
        out.c_input_bound = gc.built && gc.input_bound && Seg2hKiCkInputBound(trace, gc.input_lanes);
        out.c_matches_ref = gc.built && (gc.ck == eccomplete::ComputeCk(ki));
    }
    // (e) ground truth: child == NonHardenedChild(k_par,c_par,index).
    {
        std::array<unsigned char, 32> cp, cc;
        out.child_locked = eccomplete::NonHardenedChild(k_par32, c_par32, index, cp, cc) &&
                           out.child_priv == cp && out.child_chain == cc;
    }

    for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    return out;
}

bool Seg2DecoupledChildRejected_TESTONLY(std::span<const unsigned char> k_par32,
                                         std::span<const unsigned char> c_par32,
                                         uint32_t index,
                                         std::span<const unsigned char> wrong_child32)
{
    if (k_par32.size() != 32 || c_par32.size() != 32 || wrong_child32.size() != 32) return false;
    if (index & 0x80000000u) return false; // non-hardened only
    Seg2Plan plan;
    Seg2Witness wit;
    TraceCols ctrl, trace;
    std::vector<BoundaryPoint> bnd;
    if (!BuildSeg2Full(k_par32, c_par32, index, plan, wit, ctrl, trace, bnd)) return false;

    // A CHILD C_k over a DECOUPLED scalar that is internally consistent (commit == bind,
    // so the gadget's OWN input_bound is TRUE) — the "free/auxiliary parallel input"
    // attack. The LIVE-WIRE binding to COL_C2_KI (the register the mid-chain handoff is
    // sourced from) must catch it, ISOLATING constraint (i) (the honest trace + parent
    // end stay green; ONLY the child input-binding fails).
    const eccomplete::ScalarCkGadget gw =
        eccomplete::CkGadgetOverScalar(wrong_child32, wrong_child32);
    const bool self_consistent = gw.built && gw.input_bound;                    // the gadget itself accepts it
    const bool live_wire_rejects = !Seg2hKiCkInputBound(trace, gw.input_lanes); // COL_C2_KI mismatch
    for (auto& c : trace) memory_cleanse(c.data(), c.size() * sizeof(Fp));
    return self_consistent && live_wire_rejects;
}

// ===========================================================================
// The MONOLITHIC 2-STEP COMPOSITE: public API (native, additive).
//
// Folds TWO adjacent DeeperHardened (seg-2H) steps into ONE composite and enforces
// the inter-step C_k boundary as an IN-CIRCUIT REGISTER-EQUALITY (step1.COL_C2_KI ==
// step2.COL_KPAR) instead of the SEGMENT public-journal byte compare. PURE COMPOSITION:
// both registers are ALREADY exposed/live-wire-bound by the existing both-ends C_k
// bindings; this adds ZERO constraints to the existing AIR. See the ckd_air.h
// block on this composite for the full design and posture.
// ===========================================================================
namespace {

//! BOUNDARY register-equality (IN-CIRCUIT): step1's CHILD key register
//! COL_C2_KI equals step2's PARENT key register COL_KPAR, lane-by-lane at S2_ROW_CHILD.
//! COL_C2_KI[k] is a 32-bit MSB-first limb (k=0 MSB); COL_KPAR stores word w (0..3) as
//! two 32-bit limbs (limb 1 == high half == KPAR(w,1), limb 0 == low half == KPAR(w,0)),
//! so lane 2w := KPAR(w,1) and lane 2w+1 := KPAR(w,0) — the SAME MSB-first mapping the
//! live-wire bindings (Seg2hKiCkInputBound / Seg2CkInputBound) use. Reads ALREADY-EXPOSED
//! registers only; adds NO constraint to the existing AIR. Returns true iff all 8 lanes
//! (the full 256-bit shared scalar) are byte-equal.
bool MonoBoundaryRegEqual(const TraceCols& t_child, const TraceCols& t_parent)
{
    for (uint32_t w = 0; w < 4; ++w) {
        // lane 2w   (high half of word w): child COL_C2_KI[2w]   == parent KPAR(w,1)
        if (t_child[COL_C2_KI + 2 * w][S2_ROW_CHILD] != t_parent[COL_KPAR + w * HB + 1][S2_ROW_CHILD]) return false;
        // lane 2w+1 (low  half of word w): child COL_C2_KI[2w+1] == parent KPAR(w,0)
        if (t_child[COL_C2_KI + 2 * w + 1][S2_ROW_CHILD] != t_parent[COL_KPAR + w * HB + 0][S2_ROW_CHILD]) return false;
    }
    return true;
}

} // namespace

Monolithic2StepResult SelfCheckMonolithic2StepHardened_TESTONLY(
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2)
{
    Monolithic2StepResult out{};
    out.rows = S2_N;
    out.columns = CKD_NUM_COLUMNS;
    if (k_par1_32.size() != 32 || c_par1_32.size() != 32 ||
        k_par2_32.size() != 32 || c_par2_32.size() != 32) return out;
    if ((index1 & 0x80000000u) == 0 || (index2 & 0x80000000u) == 0) return out; // both DeeperHardened

    // ---- Build step1 (CHILD end) and step2 (PARENT end) seg-2H sub-traces. Each is the
    //      EXISTING BuildSeg2hFull path, byte-for-byte UNCHANGED. ----
    Seg2Plan p1, p2;
    Seg2Witness w1, w2;
    TraceCols c1, c2, t1, t2;
    std::vector<BoundaryPoint> b1, b2;
    if (!BuildSeg2hFull(k_par1_32, c_par1_32, index1, p1, w1, c1, t1, b1)) return out;
    if (!BuildSeg2hFull(k_par2_32, c_par2_32, index2, p2, w2, c2, t2, b2)) return out;
    out.built = true;
    std::copy(w1.ki, w1.ki + 32, out.boundary_key.begin()); // step1 child == step2 parent (honest)

    // ---- Per-step OWN validity: each sub-trace's native CheckTrace (reuses CheckSeg2Trace
    //      VERBATIM — the hardened CKD SHA + byte-shift + add-with-reduce + mod-n). ----
    out.s1_trace_ok = CheckSeg2Trace(t1, c1, b1);
    out.s2_trace_ok = CheckSeg2Trace(t2, c2, b2);

    // ---- step1 CHILD-end C_k live-wire bound to COL_C2_KI (the register the boundary reads
    //      on the child side; reuses Seg2hKiCkInputBound VERBATIM). ck_boundary_child is
    //      MEASUREMENT-ONLY — the enforcer is the register-equality, not this value. ----
    {
        std::array<unsigned char, 32> ki{};
        std::copy(w1.ki, w1.ki + 32, ki.begin());
        const eccomplete::ScalarCkGadget gc = eccomplete::CkGadgetOverScalar(ki, ki);
        out.s1_child_bound = gc.built && gc.input_bound && Seg2hKiCkInputBound(t1, gc.input_lanes);
        std::copy(gc.ck.begin(), gc.ck.end(), out.ck_boundary_child.begin());
    }
    // ---- step2 PARENT-end C_k live-wire bound to COL_KPAR (the register the boundary reads
    //      on the parent side; reuses Seg2CkInputBound VERBATIM). ck_boundary_parent is
    //      MEASUREMENT-ONLY. ----
    {
        std::array<unsigned char, 32> kp{};
        std::copy(w2.kpar, w2.kpar + 32, kp.begin());
        const eccomplete::ScalarCkGadget gp = eccomplete::CkGadgetOverScalar(kp, kp);
        out.s2_parent_bound = gp.built && gp.input_bound && Seg2CkInputBound(t2, gp.input_lanes);
        std::copy(gp.ck.begin(), gp.ck.end(), out.ck_boundary_parent.begin());
    }

    // ---- THE MONOLITHIC BOUNDARY: IN-CIRCUIT register-equality between the two ALREADY-
    //      EXPOSED registers — step1.COL_C2_KI == step2.COL_KPAR. REPLACES the SEGMENT
    //      public-journal C_k byte compare (a4d VerifyChain [2]). LOAD-BEARING. ----
    out.boundary_reg_equal = MonoBoundaryRegEqual(t1, t2);

    out.composite_ok = out.s1_trace_ok && out.s2_trace_ok &&
                       out.s1_child_bound && out.s2_parent_bound &&
                       out.boundary_reg_equal;

    for (auto& col : t1) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    for (auto& col : t2) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    return out;
}

bool Monolithic2StepSpliceRejected_TESTONLY(
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2,
    std::span<const unsigned char> wrong_par2_32, std::span<const unsigned char> wrong_chain2_32)
{
    if (wrong_par2_32.size() != 32 || wrong_chain2_32.size() != 32) return false;

    // (1) HONEST composite is native-green (step2's parent IS step1's child).
    const Monolithic2StepResult honest =
        SelfCheckMonolithic2StepHardened_TESTONLY(k_par1_32, c_par1_32, index1,
                                                  k_par2_32, c_par2_32, index2);
    if (!honest.composite_ok) return false;

    // (2) SPLICE: rebuild step2 from a DECOUPLED parent (wrong_par2). Its OWN seg-2H sub-
    //     trace is still internally valid (a real, self-consistent derivation) AND its
    //     parent C_k is self-bound; but step1.COL_C2_KI (the honest child) != step2.COL_KPAR
    //     (the decoupled parent), so the IN-CIRCUIT boundary register-equality REJECTS and
    //     the composite is NOT green. This ISOLATES the register-equality: everything else
    //     stays valid; ONLY the spliced boundary fails.
    const Monolithic2StepResult spliced =
        SelfCheckMonolithic2StepHardened_TESTONLY(k_par1_32, c_par1_32, index1,
                                                  wrong_par2_32, wrong_chain2_32, index2);
    const bool substraces_still_valid =
        spliced.built && spliced.s1_trace_ok && spliced.s2_trace_ok &&
        spliced.s1_child_bound && spliced.s2_parent_bound;
    const bool boundary_rejects = !spliced.boundary_reg_equal;
    const bool composite_rejects = !spliced.composite_ok;

    return substraces_still_valid && boundary_rejects && composite_rejects;
}

CkdAirStats GetCkdAirStats()
{
    CkdAirStats s;
    s.num_columns = CKD_NUM_COLUMNS;
    s.transition_constraints = NumTransitionConstraints();
    s.boundary_constraints = 6 * 16 + 2 * 16 + 8 + 8 + 1 + 1 + 16; // word-aligned seed
                                       // (6 Hin, 2 fs, I_R', k_i, k_i<n, I_L'<n, MBUSA)
    s.max_constraint_degree = 4; // base-4 crumb booleanity
    s.rows = N;
    return s;
}

// ============================================================================
// The prover (core)
// ============================================================================

namespace {

// Zero-knowledge trace blinding. The dominant masked DEEP-composition
// term is the degree-4 base-4 crumb booleanity on a masked column of degree
// N+B: deg(Q) = 4(N+B) - N = 3N + 4B, which must stay under the FRI bound
// MAX_CONSTRAINT_DEGREE*N. B = 64 sits with wide margin.
static_assert(3u * N + 4u * CKD_BLIND_DEGREE < stark::MAX_CONSTRAINT_DEGREE * N,
              "CKD_BLIND_DEGREE must keep the masked DEEP composition within the FRI degree bound");

//! Derive the per-proof blinding key from the PRIVATE seed AND the FULL public
//! statement. Absorbs exactly the field set + order AbsorbPublicPreamble
//! feeds the transcript (binding32, N, seed_len, I_L, I_R), then the secret seed.
void DeriveBlindKey(std::span<const unsigned char> wallet_seed,
                    std::span<const unsigned char> binding32, uint32_t seed_len,
                    std::span<const unsigned char> il, std::span<const unsigned char> ir,
                    unsigned char out64[64])
{
    static const char kTag[] = "QSAVE/v1/ckd-air-blind/v1";
    CSHA512 h;
    h.Write(reinterpret_cast<const unsigned char*>(kTag), sizeof(kTag) - 1);
    h.Write(binding32.data(), binding32.size());
    const unsigned char len_buf[4] = {static_cast<unsigned char>(N & 0xFF),
                                      static_cast<unsigned char>((N >> 8) & 0xFF),
                                      static_cast<unsigned char>((N >> 16) & 0xFF),
                                      static_cast<unsigned char>((N >> 24) & 0xFF)};
    h.Write(len_buf, 4);
    const unsigned char sl[2] = {static_cast<unsigned char>(seed_len & 0xFF),
                                 static_cast<unsigned char>((seed_len >> 8) & 0xFF)};
    h.Write(sl, 2);
    h.Write(il.data(), il.size());
    h.Write(ir.data(), ir.size());
    h.Write(wallet_seed.data(), wallet_seed.size());
    h.Finalize(out64);
}

//! Mask a committed column with r_c(x)*(x^N - 1), deg(r_c)=CKD_BLIND_DEGREE,
//! r_c a PRF stream keyed by DeriveBlindKey. Vanishes on the trace domain, so
//! every constraint is unchanged; off-domain the 29 openings become uniform.
void BlindColumn(std::vector<Fp>& coeffs, const unsigned char blind_key[64], uint32_t col)
{
    const uint32_t B = CKD_BLIND_DEGREE;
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
            uint64_t vv = 0;
            for (int b = 7; b >= 0; --b) vv = (vv << 8) | blk[8 * k + b];
            rho[produced++] = Fp(vv);
        }
        memory_cleanse(blk, sizeof(blk));
        ++counter;
    }
    coeffs.resize(static_cast<size_t>(N) + B + 1, Fp::Zero());
    for (uint32_t k = 0; k <= B; ++k) {
        coeffs[k] = coeffs[k] - rho[k];
        coeffs[N + k] = rho[k];
    }
    memory_cleanse(rho.data(), rho.size() * sizeof(Fp));
}

//! Full pipeline. `forced_il32`/`forced_ir32` non-null build the TEST-ONLY
//! adversarial proof: an honest witness trace whose b3.Hout / journal / boundary
//! all claim the forced master, with the fail-closed self-check skipped so only
//! the verifier can reject. `blind` gates the masking; `mut_*` perturbs a
//! single committed cell (also skipping the self-check).
std::vector<unsigned char> ProveCore(std::span<const unsigned char> wallet_seed,
                                     std::span<const unsigned char> binding32,
                                     const unsigned char* forced_il32,
                                     const unsigned char* forced_ir32,
                                     std::vector<unsigned char>* il_out,
                                     std::vector<unsigned char>* ir_out,
                                     bool blind = true,
                                     int64_t mut_row = -1, uint32_t mut_col = 0, uint64_t mut_delta = 0,
                                     uint32_t index = CKD_HARD_INDEX)
{
    if (binding32.size() != 32) return {};
    PublicPlan plan;
    if (!BuildPublicPlan(static_cast<uint32_t>(wallet_seed.size()), index, plan)) return {};

    WitnessPlan wp;
    if (!BuildWitnessPlan(wallet_seed, plan, wp, index)) return {};

    // The journal is the CHILD node: il = k_i (reduced child key), ir = I_R'.
    const bool forging = forced_il32 != nullptr || forced_ir32 != nullptr;
    std::vector<unsigned char> journal_il(32), journal_ir(32);
    std::memcpy(journal_il.data(), forced_il32 ? forced_il32 : wp.ki, 32);
    std::memcpy(journal_ir.data(), forced_ir32 ? forced_ir32 : wp.irp, 32);

    const uint32_t FRI_LAYERS = CanonicalFriLayers(N);
    const uint64_t LDE = static_cast<uint64_t>(N) * CKD_BLOWUP_FACTOR;

    TraceCols trace, ctrl;
    if (!BuildTrace(wp, trace, forging ? journal_il.data() : nullptr,
                    forging ? journal_ir.data() : nullptr)) return {};
    BuildControls(plan, ctrl);

    const bool mutating = mut_row >= 0;
    if (mutating) trace[mut_col][static_cast<size_t>(mut_row)] =
        trace[mut_col][static_cast<size_t>(mut_row)] + Fp(mut_delta);

    auto cleanse_trace = [&trace]() {
        for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    };

    const uint32_t num_boundary = NumBoundary(plan);
    std::vector<Fp> bc_placeholder(num_boundary, Fp::Zero());
    std::vector<BoundaryPoint> boundary = BuildBoundary(plan, journal_il, journal_ir, bc_placeholder);

    if (!forging && !mutating && !CheckTrace(trace, ctrl, boundary)) {
        cleanse_trace();
        return {};
    }

    unsigned char blind_key[64] = {0};
    if (blind) DeriveBlindKey(wallet_seed, binding32, plan.seed_len, journal_il, journal_ir, blind_key);
    const Fp omega_trace = Fp::RootOfUnity(N);
    const Fp coset_shift = Fp(Fp::GENERATOR);
    std::vector<std::vector<Fp>> trace_polys(CKD_NUM_COLUMNS);
    std::vector<std::vector<Fp>> lde(CKD_NUM_COLUMNS);
    ParallelFor(CKD_NUM_COLUMNS, 2, [&](uint64_t cb, uint64_t ce) {
        for (uint64_t col = cb; col < ce; ++col) {
            trace_polys[col] = trace[col];
            stark::INTT(trace_polys[col], omega_trace);
            if (blind) BlindColumn(trace_polys[col], blind_key, static_cast<uint32_t>(col));
            lde[col] = stark::EvaluateOnCoset(trace_polys[col], static_cast<uint32_t>(LDE), coset_shift);
        }
    });
    memory_cleanse(blind_key, sizeof(blind_key));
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

    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> trace_leaves(LDE);
    ParallelFor(LDE, 1u << 14, [&](uint64_t b, uint64_t e) {
        std::vector<Fp> leaf(CKD_NUM_COLUMNS);
        for (uint64_t i = b; i < e; ++i) {
            for (uint32_t col = 0; col < CKD_NUM_COLUMNS; ++col) leaf[col] = lde[col][i];
            trace_leaves[i] = PoseidonHash(leaf.data(), CKD_NUM_COLUMNS);
        }
    });
    MerkleTree trace_tree = BuildMerkleParallel(trace_leaves);
    trace_leaves.clear(); trace_leaves.shrink_to_fit();

    FiatShamirChannel channel;
    AbsorbPublicPreamble(channel, binding32, plan.seed_len, plan.index, journal_il, journal_ir);
    channel.AbsorbDigest(trace_tree.Root());
    CkdCoeffs coeffs;
    SqueezeCkdCoeffs(channel, num_boundary, coeffs);
    boundary = BuildBoundary(plan, journal_il, journal_ir, coeffs.bc);

    const Fp omega_lde = Fp::RootOfUnity(LDE);
    std::vector<Fp> zh_inv(CKD_BLOWUP_FACTOR);
    {
        const Fp shift_n = coset_shift.Pow(N);
        const Fp w_n = omega_lde.Pow(N);
        Fp acc = shift_n;
        for (uint32_t k = 0; k < CKD_BLOWUP_FACTOR; ++k) { zh_inv[k] = acc - Fp::One(); acc = acc * w_n; }
        BatchInverse(zh_inv);
    }

    std::vector<Fp> constraint_lde(LDE, Fp::Zero());
    {
        constexpr uint64_t CHUNK = 1u << 14;
        const uint64_t num_chunks = (LDE + CHUNK - 1) / CHUNK;
        ParallelFor(num_chunks, 2, [&](uint64_t cb, uint64_t ce) {
            std::vector<Fp> xs(CHUNK), denom(CHUNK);
            std::vector<Fp> cur(CKD_NUM_COLUMNS), nxt(CKD_NUM_COLUMNS), ctv(NUM_CTRL);
            for (uint64_t chunk_idx = cb; chunk_idx < ce; ++chunk_idx) {
                const uint64_t begin = chunk_idx * CHUNK;
                const uint64_t end = std::min(LDE, begin + CHUNK);
                const uint64_t n = end - begin;
                Fp x = coset_shift * omega_lde.Pow(begin);
                for (uint64_t j = 0; j < n; ++j) { xs[j] = x; x = x * omega_lde; }
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j;
                    const uint64_t next_i = (i + CKD_BLOWUP_FACTOR) % LDE;
                    for (uint32_t c = 0; c < CKD_NUM_COLUMNS; ++c) { cur[c] = lde[c][i]; nxt[c] = lde[c][next_i]; }
                    for (uint32_t c = 0; c < NUM_CTRL; ++c) ctv[c] = ctrl_lde[c][i];
                    RowView v{cur.data(), nxt.data(), ctv.data()};
                    CompositionVisitor comp{coeffs.tc.data()};
                    EmitConstraints(v, comp);
                    constraint_lde[i] = comp.acc * zh_inv[i % CKD_BLOWUP_FACTOR];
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

    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> constraint_leaves(LDE);
    ParallelFor(LDE, 1u << 14, [&](uint64_t b, uint64_t e) {
        for (uint64_t i = b; i < e; ++i) constraint_leaves[i] = PoseidonHash(&constraint_lde[i], 1);
    });
    MerkleTree constraint_tree = BuildMerkleParallel(constraint_leaves);
    constraint_leaves.clear(); constraint_leaves.shrink_to_fit();

    channel.AbsorbDigest(constraint_tree.Root());
    const Fp z = channel.SqueezeField();
    const Fp z_g = z * omega_trace;

    std::vector<std::vector<Fp>> ood_trace(2, std::vector<Fp>(CKD_NUM_COLUMNS));
    ParallelFor(CKD_NUM_COLUMNS, 2, [&](uint64_t cb, uint64_t ce) {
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
        for (uint32_t c = 0; c < CKD_NUM_COLUMNS; ++c) channel.AbsorbFp(ood_trace[f][c]);
    channel.AbsorbFp(ood_constraint);

    std::vector<Fp> alphas(CKD_NUM_COLUMNS), betas(CKD_NUM_COLUMNS);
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
                    for (uint32_t c = 0; c < CKD_NUM_COLUMNS; ++c) {
                        val = val + alphas[c] * (lde[c][i] - ood_trace[0][c]) * dz[j];
                        val = val + betas[c] * (lde[c][i] - ood_trace[1][c]) * dzg[j];
                    }
                    val = val + gamma * (constraint_lde[i] - ood_constraint) * dz[j];
                    deep_evals[i] = val;
                }
            }
        });
    }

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
    if (!stark::FinalFriPolynomialLength(static_cast<uint32_t>(cur_size), CKD_BLOWUP_FACTOR, final_poly_len)) {
        cleanse_all();
        return {};
    }
    std::vector<Fp> fri_final = cur_evals;
    stark::INTT(fri_final, Fp::RootOfUnity(cur_size));
    for (uint32_t i = 0; i < final_poly_len; ++i) channel.AbsorbFp(fri_final[i]);

    uint64_t grinding_nonce = 0;
    while (channel.GrindingZeroBits(grinding_nonce) < CKD_GRINDING_BITS) ++grinding_nonce;
    channel.AbsorbGrindingNonce(grinding_nonce);

    std::vector<uint64_t> query_indices;
    query_indices.reserve(CKD_NUM_QUERIES);
    while (query_indices.size() < CKD_NUM_QUERIES) {
        const uint64_t idx = channel.SqueezeIndex(LDE);
        bool dup = false;
        for (uint64_t prev : query_indices) if (prev == idx) { dup = true; break; }
        if (!dup) query_indices.push_back(idx);
    }

    std::vector<unsigned char> proof;
    proof.reserve(CkdProofExactLength());
    for (uint8_t b : CKD_PROOF_MAGIC) proof.push_back(b);
    WriteU8(proof, CKD_PROOF_VERSION);
    WriteU32LE(proof, N);
    WriteU32LE(proof, CKD_NUM_COLUMNS);
    WriteU32LE(proof, CKD_BLOWUP_FACTOR);
    WriteU32LE(proof, CKD_NUM_QUERIES);
    WriteU32LE(proof, FRI_LAYERS);
    WriteU64LE(proof, grinding_nonce);
    WriteU16LE(proof, static_cast<uint16_t>(plan.seed_len));
    WriteU32LE(proof, plan.index);
    proof.insert(proof.end(), journal_il.begin(), journal_il.end());
    proof.insert(proof.end(), journal_ir.begin(), journal_ir.end());
    WriteDigest(proof, trace_tree.Root());
    WriteDigest(proof, constraint_tree.Root());
    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < CKD_NUM_COLUMNS; ++c) WriteFp(proof, ood_trace[f][c]);
    WriteFp(proof, ood_constraint);
    for (uint32_t i = 0; i < FRI_LAYERS; ++i) WriteDigest(proof, fri_roots[i]);
    for (uint32_t i = 0; i < final_poly_len; ++i) WriteFp(proof, fri_final[i]);
    for (uint32_t q = 0; q < CKD_NUM_QUERIES; ++q) {
        const uint64_t idx = query_indices[q];
        for (uint32_t c = 0; c < CKD_NUM_COLUMNS; ++c) WriteFp(proof, lde[c][idx]);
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

    if (il_out) il_out->assign(wp.ki, wp.ki + 32);   // k_i (child private key, reduced)
    if (ir_out) ir_out->assign(wp.irp, wp.irp + 32); // I_R' (child chain code)
    cleanse_all();
    return proof;
}

} // namespace

std::vector<unsigned char> ProveMasterDerivation(std::span<const unsigned char> wallet_seed,
                                                 std::span<const unsigned char> binding32,
                                                 std::vector<unsigned char>& il_out,
                                                 std::vector<unsigned char>& ir_out)
{
    return ProveCore(wallet_seed, binding32, nullptr, nullptr, &il_out, &ir_out);
}

std::vector<unsigned char> ProveMasterDerivationIndexed(std::span<const unsigned char> wallet_seed,
                                                        std::span<const unsigned char> binding32,
                                                        uint32_t index,
                                                        std::vector<unsigned char>& il_out,
                                                        std::vector<unsigned char>& ir_out)
{
    return ProveCore(wallet_seed, binding32, nullptr, nullptr, &il_out, &ir_out, /*blind=*/true,
                     /*mut_row=*/-1, /*mut_col=*/0, /*mut_delta=*/0, index);
}

bool SelfCheckTrace_TESTONLY(std::span<const unsigned char> wallet_seed,
                             std::span<const unsigned char> binding32,
                             uint32_t index,
                             std::vector<unsigned char>& ilp_out,
                             std::vector<unsigned char>& irp_out)
{
    if (binding32.size() != 32) return false;
    PublicPlan plan;
    if (!BuildPublicPlan(static_cast<uint32_t>(wallet_seed.size()), index, plan)) return false;
    WitnessPlan wp;
    if (!BuildWitnessPlan(wallet_seed, plan, wp, index)) return false;
    ilp_out.assign(wp.ki, wp.ki + 32);   // the child key k_i
    irp_out.assign(wp.irp, wp.irp + 32); // child chain code I_R'

    TraceCols trace, ctrl;
    if (!BuildTrace(wp, trace, nullptr, nullptr)) return false;
    BuildControls(plan, ctrl);
    const uint32_t num_boundary = NumBoundary(plan);
    std::vector<Fp> bc(num_boundary, Fp::Zero());
    std::vector<BoundaryPoint> boundary =
        BuildBoundary(plan, std::span<const unsigned char>(wp.ki, 32),
                      std::span<const unsigned char>(wp.irp, 32), bc);
    const bool ok = CheckTrace(trace, ctrl, boundary);
    for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    return ok;
}

// ============================================================================
// CHAIN-VERIFIER GATING STEP — the HARDENED-path BOTH-ENDS C_k journal. Two LIVE-WIRE input
// bindings: the existing C_k gadget's row-0 rate lanes
// must equal the hardened derivation's ACTUAL parent/child registers — not a
// free/auxiliary parallel input. Mirrors Seg2CkInputBound at the HARDENED child
// row (ROW_CHILD == 976). ADDITIVE: no existing hardened function is touched.
// ============================================================================
namespace {

//! Chain-verifier PARENT-end C_k input-binding (LIVE WIRE): the existing gadget's row-0 rate
//! lanes (pack8_BE of the committed scalar) equal pack8_BE of the hardened
//! derivation's ACTUAL k_par register (COL_KPAR — the master I_L feeding the
//! hardened child, the SAME wire the CKD HMAC key-load / add-with-reduce consume
//! as the parent) at ROW_CHILD. Same word/half-limb mapping as Seg2CkInputBound.
bool HardenedKparCkInputBound(const TraceCols& trace, const std::array<stark::Fp, 8>& input_lanes)
{
    for (uint32_t w = 0; w < 4; ++w) {
        // BE limb 2w = high half of word w = KPAR(w,1); BE limb 2w+1 = low half = KPAR(w,0).
        if (input_lanes[2 * w]     != trace[COL_KPAR + w * HB + 1][ROW_CHILD]) return false;
        if (input_lanes[2 * w + 1] != trace[COL_KPAR + w * HB + 0][ROW_CHILD]) return false;
    }
    return true;
}

//! Chain-verifier CHILD-end C_k input-binding (LIVE WIRE): the existing gadget's row-0 rate
//! lanes equal the hardened derivation's ACTUAL child OUTPUT wire COL_C2_KI (the
//! k_i the mod-n add-with-reduce PRODUCED, MSB-first 32-bit limbs) at ROW_CHILD —
//! NOT a re-supplied copy. lane k == COL_C2_KI[k] directly (both BE 32-bit, k=0 MSB).
bool HardenedKiCkInputBound(const TraceCols& trace, const std::array<stark::Fp, 8>& input_lanes)
{
    for (uint32_t k = 0; k < 8; ++k)
        if (input_lanes[k] != trace[COL_C2_KI + k][ROW_CHILD]) return false;
    return true;
}

} // namespace

HardenedCkEndsResult SelfCheckHardenedCkEnds_TESTONLY(std::span<const unsigned char> wallet_seed,
                                                      std::span<const unsigned char> binding32,
                                                      uint32_t index)
{
    HardenedCkEndsResult out{};
    out.rows = N;
    out.columns = CKD_NUM_COLUMNS;
    if (binding32.size() != 32) return out;

    // ---- Build the hardened trace: the EXISTING SelfCheckTrace path, unchanged. ----
    PublicPlan plan;
    if (!BuildPublicPlan(static_cast<uint32_t>(wallet_seed.size()), index, plan)) return out;
    WitnessPlan wp;
    if (!BuildWitnessPlan(wallet_seed, plan, wp, index)) return out;
    TraceCols trace, ctrl;
    if (!BuildTrace(wp, trace, nullptr, nullptr)) return out;
    BuildControls(plan, ctrl);
    const uint32_t num_boundary = NumBoundary(plan);
    std::vector<Fp> bc(num_boundary, Fp::Zero());
    std::vector<BoundaryPoint> boundary =
        BuildBoundary(plan, std::span<const unsigned char>(wp.ki, 32),
                      std::span<const unsigned char>(wp.irp, 32), bc);
    out.built = true;
    // the hardened parent key (master I_L = k_par) and child output k_i.
    std::copy(wp.il, wp.il + 32, out.k_par.begin());
    std::copy(wp.ki, wp.ki + 32, out.child_ki.begin());

    // (a) native CheckTrace over the hardened master + CKD HMAC + add-with-reduce.
    out.sha_check_passed = CheckTrace(trace, ctrl, boundary);

    // (b) PARENT end: the EXISTING Poseidon C_k gadget over k_par (COL_KPAR),
    //     input-bound to the LIVE k_par register (chains BACK to the master).
    {
        const eccomplete::ScalarCkGadget gp =
            eccomplete::CkGadgetOverScalar(out.k_par, out.k_par);
        out.ck_parent = gp.ck;
        out.p_rounds_ok = gp.built && gp.rounds_ok;
        out.p_output_bound = gp.built && gp.output_bound;
        out.p_input_bound = gp.built && gp.input_bound && HardenedKparCkInputBound(trace, gp.input_lanes);
        out.p_matches_ref = gp.built && (out.ck_parent == eccomplete::ComputeCk(out.k_par));
    }

    // (c) CHILD end: the SAME existing gadget over the child OUTPUT k_i (COL_C2_KI),
    //     input-bound to the LIVE COL_C2_KI wire (chains FORWARD into the non-hardened pair).
    {
        const eccomplete::ScalarCkGadget gc =
            eccomplete::CkGadgetOverScalar(out.child_ki, out.child_ki);
        out.ck_child = gc.ck;
        out.c_rounds_ok = gc.built && gc.rounds_ok;
        out.c_output_bound = gc.built && gc.output_bound;
        out.c_input_bound = gc.built && gc.input_bound && HardenedKiCkInputBound(trace, gc.input_lanes);
        out.c_matches_ref = gc.built && (out.ck_child == eccomplete::ComputeCk(out.child_ki));
    }

    for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    return out;
}

bool HardenedCkWrongScalarRejected_TESTONLY(std::span<const unsigned char> wallet_seed,
                                            std::span<const unsigned char> binding32,
                                            uint32_t index,
                                            std::span<const unsigned char> wrong_scalar32)
{
    if (binding32.size() != 32 || wrong_scalar32.size() != 32) return false;
    PublicPlan plan;
    if (!BuildPublicPlan(static_cast<uint32_t>(wallet_seed.size()), index, plan)) return false;
    WitnessPlan wp;
    if (!BuildWitnessPlan(wallet_seed, plan, wp, index)) return false;
    TraceCols trace, ctrl;
    if (!BuildTrace(wp, trace, nullptr, nullptr)) return false;

    // A gadget over a wrong scalar that is INTERNALLY consistent (commit == bind, so
    // the gadget's OWN input_bound is TRUE) — the "free/auxiliary parallel input"
    // attack. The LIVE-WIRE binding to the derivation register must catch it.
    const eccomplete::ScalarCkGadget gw = eccomplete::CkGadgetOverScalar(wrong_scalar32, wrong_scalar32);
    const bool self_consistent = gw.built && gw.input_bound; // the gadget itself accepts it
    const bool parent_rejects = !HardenedKparCkInputBound(trace, gw.input_lanes); // COL_KPAR mismatch
    const bool child_rejects  = !HardenedKiCkInputBound(trace, gw.input_lanes);   // COL_C2_KI mismatch
    for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    return self_consistent && parent_rejects && child_rejects;
}

// ============================================================================
// SEED<->AUTHORITY BINDING (clause-2 half) — the in-circuit C_seed gadget over
// ckd_air's b1 PRIVATE wallet-seed block. Reproduces the standalone reference
// ComputeCseed(wallet_seed) (cseed.h) EXACTLY, over a Poseidon SPONGE architected
// as the FIRST BLOCK (extensible to N blocks), bound to the LIVE b1 seed the master
// HMAC consumes. ADDITIVE: no existing hardened function/column/constraint/boundary
// is touched (mirrors the chain-verifier decoupled-sub-trace + live-wire binding pattern).
// ============================================================================
namespace {

// b1 seed landmark: at global row 143 (b1 round 15) the WIN sliding window exposes
// ALL 16 message words at once — WIN[15-w] == message word M_w. M0.. carry the seed
// bytes (M_w == BE64(seed[8w..8w+7])); M15 == (128+seed_len)*8 is b1's sha-pad LENGTH
// word (the length-tie source). The 0x80/pad words (M_{>=ceil(seed_len/8)}) are never
// read by the gadget, so no sha-pad byte can leak into a seed lane.
constexpr uint32_t CS_SEED_ROW  = 1 * ROWS + 15;                // 143

//! LIVE-WIRE input-binding: the C_seed seed lanes
//! (input[2..]) equal the ACTUAL b1 seed message words the master HMAC consumes, read
//! at CS_SEED_ROW — message word M_w == WIN[15-w] (2 half-limbs), lane 2w == M_w high
//! 32 == WIN[15-w].limb1, lane 2w+1 == M_w low 32 == WIN[15-w].limb0. Binds the WHOLE
//! seed message words (bytes [0..8*floor(seed_len/8))); a partial final word's
//! byte-masked lane is the non-aligned/multi-block follow-up, so this requires the
//! bound whole-word lanes to cover ALL seed lanes (true for word-aligned seeds such
//! as the 16B TV1). NEVER reads the 0x80/pad/len words -> no sha-pad byte in a lane.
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
//! C_seed. (M15 fits in 32 bits for all in-scope seed lengths; both half-limbs read.)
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
                                            std::span<const unsigned char> binding32,
                                            uint32_t index)
{
    CseedB1Result out{};
    out.rows = N;
    out.columns = CKD_NUM_COLUMNS;
    out.seed_len = static_cast<uint32_t>(wallet_seed.size());
    if (binding32.size() != 32) return out;

    // ---- Build the hardened trace: the EXISTING SelfCheckTrace path, unchanged. ----
    PublicPlan plan;
    if (!BuildPublicPlan(static_cast<uint32_t>(wallet_seed.size()), index, plan)) return out;
    WitnessPlan wp;
    if (!BuildWitnessPlan(wallet_seed, plan, wp, index)) return out;
    TraceCols trace, ctrl;
    if (!BuildTrace(wp, trace, nullptr, nullptr)) return out;
    BuildControls(plan, ctrl);
    const uint32_t num_boundary = NumBoundary(plan);
    std::vector<Fp> bc(num_boundary, Fp::Zero());
    std::vector<BoundaryPoint> boundary =
        BuildBoundary(plan, std::span<const unsigned char>(wp.ki, 32),
                      std::span<const unsigned char>(wp.irp, 32), bc);
    out.built = true;

    // (a) the hardened derivation is STILL native-green (the C_seed sub-trace is a
    //     decoupled block bound to the live b1 wires; no existing constraint changed).
    out.sha_check_passed = CheckTrace(trace, ctrl, boundary);

    // (b) assemble the C_seed input over the LIVE seed and build the sponge sub-trace.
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
        out.input_bound = CseedInputBound(trace, input, out.seed_len);
        out.length_tie = CseedLengthTie(trace, input);
        // ground truth: journal C_seed == ComputeCseed(wallet_seed) (== bf9f6543.. TV1).
        unsigned char ref[32];
        QSAVE::seedproof::ComputeCseed(wallet_seed, ref);
        out.cseed_matches_ref = (std::memcmp(cseed, ref, 32) == 0);
    }

    for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    for (auto& col : sub) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    return out;
}

bool CseedWrongSeedRejected_TESTONLY(std::span<const unsigned char> wallet_seed,
                                     std::span<const unsigned char> binding32,
                                     uint32_t index,
                                     std::span<const unsigned char> wrong_seed)
{
    if (binding32.size() != 32) return false;
    if (wrong_seed.size() != wallet_seed.size()) return false; // same length -> lanes are the discriminator
    PublicPlan plan;
    if (!BuildPublicPlan(static_cast<uint32_t>(wallet_seed.size()), index, plan)) return false;
    WitnessPlan wp;
    if (!BuildWitnessPlan(wallet_seed, plan, wp, index)) return false;
    TraceCols trace;
    if (!BuildTrace(wp, trace, nullptr, nullptr)) return false;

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

std::vector<unsigned char> ProveMasterDerivationForged_TESTONLY(
    std::span<const unsigned char> wallet_seed,
    std::span<const unsigned char> forced_il32,
    std::span<const unsigned char> forced_ir32,
    std::span<const unsigned char> binding32)
{
    if (forced_il32.size() != 32 || forced_ir32.size() != 32) return {};
    return ProveCore(wallet_seed, binding32, forced_il32.data(), forced_ir32.data(), nullptr, nullptr);
}

std::vector<unsigned char> ProveMasterDerivationUnblinded_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32,
    std::vector<unsigned char>& il_out, std::vector<unsigned char>& ir_out)
{
    return ProveCore(wallet_seed, binding32, nullptr, nullptr, &il_out, &ir_out, /*blind=*/false);
}

std::vector<unsigned char> ProveMasterDerivation_CellMutate_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32,
    uint32_t row, uint32_t col, uint64_t delta)
{
    return ProveCore(wallet_seed, binding32, nullptr, nullptr, nullptr, nullptr, /*blind=*/true,
                     static_cast<int64_t>(row), col, delta);
}

std::array<unsigned char, 64> DeriveBlindKey_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32,
    uint32_t seed_len, std::span<const unsigned char> il, std::span<const unsigned char> ir)
{
    std::array<unsigned char, 64> out{};
    DeriveBlindKey(wallet_seed, binding32, seed_len, il, ir, out.data());
    return out;
}

ModNResult ModNCheck_TESTONLY(std::span<const unsigned char> il32)
{
    ModNResult r;
    if (il32.size() != 32) return r;
    uint32_t a[8];
    for (uint32_t k = 0; k < 8; ++k) {
        const uint32_t w = k / 2;
        const uint64_t word = ReadBE64(il32.data() + 8 * w);
        a[k] = (k % 2 == 0) ? static_cast<uint32_t>(word >> 32)
                            : static_cast<uint32_t>(word & 0xFFFFFFFFu);
    }
    ModNWitness mw;
    ComputeModNWitness(a, mw);
    r.lt_n = mw.lt_n;
    r.nonzero = mw.nonzero;
    return r;
}

ReduceResult ReduceCheck_TESTONLY(std::span<const unsigned char> ilp32,
                                  std::span<const unsigned char> kpar32)
{
    ReduceResult r;
    if (ilp32.size() != 32 || kpar32.size() != 32) return r;
    uint32_t ilp[8], kp[8];
    for (uint32_t k = 0; k < 8; ++k) {
        const uint64_t wi = ReadBE64(ilp32.data() + 8 * (k / 2));
        const uint64_t wk = ReadBE64(kpar32.data() + 8 * (k / 2));
        ilp[k] = (k % 2 == 0) ? static_cast<uint32_t>(wi >> 32) : static_cast<uint32_t>(wi & 0xFFFFFFFFu);
        kp[k]  = (k % 2 == 0) ? static_cast<uint32_t>(wk >> 32) : static_cast<uint32_t>(wk & 0xFFFFFFFFu);
    }
    ReduceWitness w;
    ComputeReduceWitness(ilp, kp, w);
    r.ilp_lt_n = (w.ilbor[0] == 1);
    r.ge = (w.ge != 0);
    uint64_t s = 0;
    for (int k = 0; k < 8; ++k) s += w.ki[k];
    r.ki_nonzero = (s != 0);
    r.ki.assign(32, 0);
    for (uint32_t k = 0; k < 8; ++k) {
        r.ki[4 * k + 0] = static_cast<unsigned char>(w.ki[k] >> 24);
        r.ki[4 * k + 1] = static_cast<unsigned char>(w.ki[k] >> 16);
        r.ki[4 * k + 2] = static_cast<unsigned char>(w.ki[k] >> 8);
        r.ki[4 * k + 3] = static_cast<unsigned char>(w.ki[k]);
    }
    return r;
}

CkdMasterLayout CkdMasterLayout_TESTONLY()
{
    // The mod-n gadget is REPOINTED to ROW_CHILD (k_i < n final borrow).
    return CkdMasterLayout{ROW_CHILD, COL_NBOR + 0};
}

// ============================================================================
// The verifier
// ============================================================================

bool VerifyMasterDerivationProofCore(const CkdStarkProof& proof,
                                     std::span<const unsigned char> binding32)
{
    if (!ValidateCkdParams(proof)) return false;
    if (binding32.size() != 32) return false;
    if (proof.queries.size() != proof.num_queries) return false;
    if (proof.ood_trace_evals.size() != 2) return false;
    for (const auto& frame : proof.ood_trace_evals) if (frame.size() != proof.num_columns) return false;
    if (proof.ood_constraint_evals.size() != 1) return false;
    if (proof.fri_commitments.size() != proof.fri_layers) return false;

    PublicPlan plan;
    if (!BuildPublicPlan(proof.seed_len, proof.index, plan)) return false;
    TraceCols ctrl;
    BuildControls(plan, ctrl);
    const uint32_t num_boundary = NumBoundary(plan);

    FiatShamirChannel channel;
    AbsorbPublicPreamble(channel, binding32, plan.seed_len, proof.index, proof.il, proof.ir);
    channel.AbsorbDigest(proof.trace_commitment);
    CkdCoeffs coeffs;
    SqueezeCkdCoeffs(channel, num_boundary, coeffs);
    const std::vector<BoundaryPoint> boundary = BuildBoundary(plan, proof.il, proof.ir, coeffs.bc);

    channel.AbsorbDigest(proof.constraint_commitment);
    const Fp z = channel.SqueezeField();
    const Fp g = Fp::RootOfUnity(N);
    const Fp z_g = z * g;

    for (const auto& frame : proof.ood_trace_evals) for (const Fp& val : frame) channel.AbsorbFp(val);
    channel.AbsorbFp(proof.ood_constraint_evals[0]);

    const Fp omega_trace = Fp::RootOfUnity(N);
    std::vector<Fp> ctrl_at_z(NUM_CTRL);
    for (uint32_t c = 0; c < NUM_CTRL; ++c) {
        std::vector<Fp> poly = ctrl[c];
        stark::INTT(poly, omega_trace);
        ctrl_at_z[c] = stark::EvaluatePolynomial(poly, z);
    }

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

    std::vector<Fp> alphas, betas, gammas;
    alphas.reserve(proof.num_columns); betas.reserve(proof.num_columns);
    for (uint32_t i = 0; i < proof.num_columns; ++i) alphas.push_back(channel.SqueezeField());
    for (uint32_t i = 0; i < proof.num_columns; ++i) betas.push_back(channel.SqueezeField());
    gammas.push_back(channel.SqueezeField());

    std::vector<Fp> fri_alphas;
    fri_alphas.reserve(proof.fri_layers);
    for (uint32_t i = 0; i < proof.fri_layers; ++i) { channel.AbsorbDigest(proof.fri_commitments[i]); fri_alphas.push_back(channel.SqueezeField()); }
    for (const Fp& coeff : proof.fri_final_coeffs) channel.AbsorbFp(coeff);

    if (channel.GrindingZeroBits(proof.grinding_nonce) < CKD_GRINDING_BITS) return false;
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

bool ComputeOodAndQueryPoints_TESTONLY(const CkdStarkProof& proof,
                                       std::span<const unsigned char> binding32,
                                       CkdOodQueryPoints& out)
{
    if (!ValidateCkdParams(proof)) return false;
    if (binding32.size() != 32) return false;
    if (proof.ood_trace_evals.size() != 2) return false;
    if (proof.fri_commitments.size() != proof.fri_layers) return false;

    PublicPlan plan;
    if (!BuildPublicPlan(proof.seed_len, proof.index, plan)) return false;
    const uint32_t num_boundary = NumBoundary(plan);

    FiatShamirChannel channel;
    AbsorbPublicPreamble(channel, binding32, plan.seed_len, proof.index, proof.il, proof.ir);
    channel.AbsorbDigest(proof.trace_commitment);
    CkdCoeffs coeffs;
    SqueezeCkdCoeffs(channel, num_boundary, coeffs);
    channel.AbsorbDigest(proof.constraint_commitment);
    const Fp z = channel.SqueezeField();
    const Fp g = Fp::RootOfUnity(N);
    out.z = z;
    out.z_g = z * g;
    for (const auto& frame : proof.ood_trace_evals) for (const Fp& val : frame) channel.AbsorbFp(val);
    channel.AbsorbFp(proof.ood_constraint_evals[0]);
    for (uint32_t i = 0; i < proof.num_columns; ++i) (void)channel.SqueezeField();
    for (uint32_t i = 0; i < proof.num_columns; ++i) (void)channel.SqueezeField();
    (void)channel.SqueezeField();
    for (uint32_t i = 0; i < proof.fri_layers; ++i) {
        channel.AbsorbDigest(proof.fri_commitments[i]);
        (void)channel.SqueezeField();
    }
    for (const Fp& coeff : proof.fri_final_coeffs) channel.AbsorbFp(coeff);
    if (channel.GrindingZeroBits(proof.grinding_nonce) < CKD_GRINDING_BITS) return false;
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

// ===========================================================================
// The MONOLITHIC 5-STEP COMPOSITE: public API (native, additive).
//
// Folds the whole wallet path m/84'/0'/0'/0/0 into ONE composite and enforces the
// FOUR inter-step C_k boundaries as IN-CIRCUIT REGISTER-EQUALITIES + the step0
// C_seed anti-splice IN-CIRCUIT. PURE COMPOSITION: every boundary register (and the
// C_seed b1 seed words) is ALREADY exposed by an existing both-ends live-wire; this
// adds ZERO constraints to any existing AIR. Extends the 2-step native composite across the three step-
// type transitions (Hardened->DeeperHardened, DeeperHardened->NonHardened,
// NonHardened->NonHardened). See the ckd_air.h block on this composite for the full design.
// ===========================================================================
namespace {

//! GENERALIZED boundary register-equality (IN-CIRCUIT), the 5-step extension of
//! the 2-step native composite's MonoBoundaryRegEqual to EXPLICIT rows: child key register COL_C2_KI @
//! row_child equals parent key register COL_KPAR @ row_parent, lane-by-lane (8 x
//! 32-bit MSB-first). SAME word/HB high-low mapping as MonoBoundaryRegEqual — child
//! lane 2w == KPAR(w,1) (high half of word w), child lane 2w+1 == KPAR(w,0) (low
//! half) — the exact mapping the live-wire bindings (Seg2CkInputBound /
//! HardenedKparCkInputBound on the parent side; Seg2hKiCkInputBound /
//! HardenedKiCkInputBound on the child side) use. row_child/row_parent differ only for
//! boundary b0 (the hardened master circuit ends live at ROW_CHILD, seg-2/seg-2H ends at
//! S2_ROW_CHILD). Reads ALREADY-EXPOSED registers only; adds NO constraint. Returns
//! true iff all 8 lanes (the full 256-bit shared scalar) are byte-equal.
//! (MonoBoundaryRegEqual(a,b) == BoundaryRegEqualAtRows(a, S2_ROW_CHILD, b, S2_ROW_CHILD).)
bool BoundaryRegEqualAtRows(const TraceCols& t_child, uint32_t row_child,
                            const TraceCols& t_parent, uint32_t row_parent)
{
    for (uint32_t w = 0; w < 4; ++w) {
        if (t_child[COL_C2_KI + 2 * w][row_child]     != t_parent[COL_KPAR + w * HB + 1][row_parent]) return false;
        if (t_child[COL_C2_KI + 2 * w + 1][row_child] != t_parent[COL_KPAR + w * HB + 0][row_parent]) return false;
    }
    return true;
}

//! One built chain step: its RETAINED trace (caller cleanses) + native trace-check +
//! both C_k live-wire bindings + the rows its child/parent key registers live at + the
//! keys + measurement C_k values. For the hardened master circuit step0 it also carries the C_seed
//! anti-splice. The step is built via the EXISTING build path for its kind, byte-for-byte
//! UNCHANGED; this struct only READS the resulting already-exposed registers.
struct MonoStep {
    bool built{false};
    bool trace_ok{false};
    bool parent_bound{false};    // parent C_k -> COL_KPAR
    bool child_bound{false};     // child  C_k -> COL_C2_KI
    TraceCols trace;             // RETAINED for the boundary register reads
    uint32_t child_row{0};
    uint32_t parent_row{0};
    std::array<unsigned char, 32> parent_key{};  // k_par (master I_L for MasterA4b)
    std::array<unsigned char, 32> child_key{};   // k_i
    std::array<unsigned char, 32> ck_parent{};   // measurement-only
    std::array<unsigned char, 32> ck_child{};    // measurement-only
    // The child C_k gadget's 8 pack8_BE rate lanes — pack8_BE(child_key), tied to the
    // LIVE child OUTPUT register COL_C2_KI @ child_row by child_bound (Seg2hKiCkInputBound
    // / HardenedKiCkInputBound). SURFACED for the LEAF-HANDOFF register-equality (step4's
    // child key register == the leaf-binding's leaf-key register). Additive; no constraint.
    std::array<stark::Fp, 8> child_input_lanes{};
    // MasterA4b only: the in-circuit C_seed anti-splice.
    bool cseed_ok{false};
    std::array<unsigned char, 32> c_seed{};
    uint32_t seed_len{0};
};

void CleanseMonoStep(MonoStep& s)
{
    for (auto& col : s.trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
}

//! Build a seg-2H (hardened) or seg-2 (non-hardened) step: the EXISTING BuildSeg2hFull
//! / BuildSeg2Full path (UNCHANGED), its CheckSeg2Trace, and BOTH C_k live-wire bindings
//! (parent -> COL_KPAR via Seg2CkInputBound, child -> COL_C2_KI via Seg2hKiCkInputBound),
//! all at S2_ROW_CHILD. Retains the trace.
MonoStep BuildMonoSeg2Step(std::span<const unsigned char> k_par32, std::span<const unsigned char> c_par32,
                           uint32_t index, bool hardened)
{
    MonoStep s;
    if (k_par32.size() != 32 || c_par32.size() != 32) return s;
    Seg2Plan plan; Seg2Witness wit; TraceCols ctrl; std::vector<BoundaryPoint> bnd;
    const bool built = hardened
        ? BuildSeg2hFull(k_par32, c_par32, index, plan, wit, ctrl, s.trace, bnd)
        : BuildSeg2Full(k_par32, c_par32, index, plan, wit, ctrl, s.trace, bnd);
    if (!built) return s;
    s.built = true;
    s.child_row = S2_ROW_CHILD;
    s.parent_row = S2_ROW_CHILD;
    std::copy(k_par32.begin(), k_par32.end(), s.parent_key.begin());
    std::copy(wit.ki, wit.ki + 32, s.child_key.begin());
    s.trace_ok = CheckSeg2Trace(s.trace, ctrl, bnd);
    {
        const eccomplete::ScalarCkGadget gp = eccomplete::CkGadgetOverScalar(s.parent_key, s.parent_key);
        s.parent_bound = gp.built && gp.input_bound && Seg2CkInputBound(s.trace, gp.input_lanes);
        std::copy(gp.ck.begin(), gp.ck.end(), s.ck_parent.begin());
    }
    {
        const eccomplete::ScalarCkGadget gc = eccomplete::CkGadgetOverScalar(s.child_key, s.child_key);
        s.child_bound = gc.built && gc.input_bound && Seg2hKiCkInputBound(s.trace, gc.input_lanes);
        std::copy(gc.ck.begin(), gc.ck.end(), s.ck_child.begin());
        s.child_input_lanes = gc.input_lanes; // pack8_BE(child_key); tied to COL_C2_KI by child_bound
    }
    return s;
}

//! Build the hardened master circuit MASTER (seed-anchored) step0: the EXISTING BuildTrace path (UNCHANGED),
//! its CheckTrace, BOTH C_k live-wire bindings at ROW_CHILD (parent -> COL_KPAR via
//! HardenedKparCkInputBound, child -> COL_C2_KI via HardenedKiCkInputBound), and the
//! in-circuit C_seed anti-splice (CseedInputBound live-wire to the b1 seed words +
//! rounds + length-tie + output). Retains the trace.
MonoStep BuildMonoMasterStep(std::span<const unsigned char> wallet_seed,
                             std::span<const unsigned char> binding32, uint32_t index)
{
    MonoStep s;
    if (binding32.size() != 32) return s;
    PublicPlan plan;
    if (!BuildPublicPlan(static_cast<uint32_t>(wallet_seed.size()), index, plan)) return s;
    WitnessPlan wp;
    if (!BuildWitnessPlan(wallet_seed, plan, wp, index)) return s;
    TraceCols ctrl;
    if (!BuildTrace(wp, s.trace, nullptr, nullptr)) return s;
    BuildControls(plan, ctrl);
    const uint32_t num_boundary = NumBoundary(plan);
    std::vector<Fp> bc(num_boundary, Fp::Zero());
    std::vector<BoundaryPoint> boundary =
        BuildBoundary(plan, std::span<const unsigned char>(wp.ki, 32),
                      std::span<const unsigned char>(wp.irp, 32), bc);
    s.built = true;
    s.child_row = ROW_CHILD;
    s.parent_row = ROW_CHILD;
    std::copy(wp.il, wp.il + 32, s.parent_key.begin()); // master I_L = k_par side
    std::copy(wp.ki, wp.ki + 32, s.child_key.begin());
    s.trace_ok = CheckTrace(s.trace, ctrl, boundary);
    {
        const eccomplete::ScalarCkGadget gp = eccomplete::CkGadgetOverScalar(s.parent_key, s.parent_key);
        s.parent_bound = gp.built && gp.input_bound && HardenedKparCkInputBound(s.trace, gp.input_lanes);
        std::copy(gp.ck.begin(), gp.ck.end(), s.ck_parent.begin());
    }
    {
        const eccomplete::ScalarCkGadget gc = eccomplete::CkGadgetOverScalar(s.child_key, s.child_key);
        s.child_bound = gc.built && gc.input_bound && HardenedKiCkInputBound(s.trace, gc.input_lanes);
        std::copy(gc.ck.begin(), gc.ck.end(), s.ck_child.begin());
        s.child_input_lanes = gc.input_lanes; // pack8_BE(child_key); tied to COL_C2_KI by child_bound
    }
    {
        const std::vector<Fp> input = cseedair::CseedAssembleInput(wallet_seed);
        std::vector<std::vector<Fp>> sub; uint32_t nblk = 0; unsigned char cseed[32];
        if (cseedair::CseedBuildSubTrace(input, sub, nblk, cseed)) {
            const bool rounds = cseedair::CseedRoundsHold(sub, nblk, input);
            const bool outb   = cseedair::CseedOutputBound(sub, nblk, cseed);
            const bool inb    = CseedInputBound(s.trace, input, static_cast<uint32_t>(wallet_seed.size()));
            const bool lt     = CseedLengthTie(s.trace, input);
            s.cseed_ok = rounds && outb && inb && lt;
            std::copy(cseed, cseed + 32, s.c_seed.begin());
            s.seed_len = static_cast<uint32_t>(wallet_seed.size());
            for (auto& col : sub) memory_cleanse(col.data(), col.size() * sizeof(Fp));
        }
    }
    return s;
}

//! Build the CHILD-side (honest) and PARENT-side steps of boundary `bi` (0..3). The
//! parent-side is built from the (parent_k, parent_c) override: the DECOUPLED pair for
//! the splice negative, or the honest parent inputs for the minimal-difference negative.
//! Returns true iff both sides built.
bool BuildMonoBoundaryPair(
    uint32_t bi,
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32, uint32_t index0,
    std::span<const unsigned char> k1, std::span<const unsigned char> c1, uint32_t index1,
    std::span<const unsigned char> k2, std::span<const unsigned char> c2, uint32_t index2,
    std::span<const unsigned char> k3, std::span<const unsigned char> c3, uint32_t index3,
    uint32_t index4,
    std::span<const unsigned char> parent_k, std::span<const unsigned char> parent_c,
    MonoStep& child, MonoStep& parent)
{
    switch (bi) {
        case 0: // b0: child = step0 (the hardened master circuit); parent = step1 (seg-2H)
            child  = BuildMonoMasterStep(wallet_seed, binding32, index0);
            parent = BuildMonoSeg2Step(parent_k, parent_c, index1, /*hardened=*/true);
            break;
        case 1: // b1: child = step1 (seg-2H); parent = step2 (seg-2H)
            child  = BuildMonoSeg2Step(k1, c1, index1, /*hardened=*/true);
            parent = BuildMonoSeg2Step(parent_k, parent_c, index2, /*hardened=*/true);
            break;
        case 2: // b2: child = step2 (seg-2H); parent = step3 (seg-2)
            child  = BuildMonoSeg2Step(k2, c2, index2, /*hardened=*/true);
            parent = BuildMonoSeg2Step(parent_k, parent_c, index3, /*hardened=*/false);
            break;
        case 3: // b3: child = step3 (seg-2); parent = step4 (seg-2)
            child  = BuildMonoSeg2Step(k3, c3, index3, /*hardened=*/false);
            parent = BuildMonoSeg2Step(parent_k, parent_c, index4, /*hardened=*/false);
            break;
        default: return false;
    }
    return child.built && parent.built;
}

} // namespace

Monolithic5StepResult SelfCheckMonolithic5StepFull_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32, uint32_t index0,
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2,
    std::span<const unsigned char> k_par3_32, std::span<const unsigned char> c_par3_32, uint32_t index3,
    std::span<const unsigned char> k_par4_32, std::span<const unsigned char> c_par4_32, uint32_t index4)
{
    Monolithic5StepResult out{};
    out.rows_master = N;
    out.rows_seg = S2_N;
    out.columns = CKD_NUM_COLUMNS;
    // Dispatch guards: step0/1/2 hardened (>= 2^31); step3/4 non-hardened (< 2^31).
    if ((index0 & 0x80000000u) == 0 || (index1 & 0x80000000u) == 0 || (index2 & 0x80000000u) == 0) return out;
    if ((index3 & 0x80000000u) != 0 || (index4 & 0x80000000u) != 0) return out;

    // ---- Build all five sub-traces via the EXISTING build paths (UNCHANGED). ----
    MonoStep s0 = BuildMonoMasterStep(wallet_seed, binding32, index0);
    MonoStep s1 = BuildMonoSeg2Step(k_par1_32, c_par1_32, index1, /*hardened=*/true);
    MonoStep s2 = BuildMonoSeg2Step(k_par2_32, c_par2_32, index2, /*hardened=*/true);
    MonoStep s3 = BuildMonoSeg2Step(k_par3_32, c_par3_32, index3, /*hardened=*/false);
    MonoStep s4 = BuildMonoSeg2Step(k_par4_32, c_par4_32, index4, /*hardened=*/false);
    out.built = s0.built && s1.built && s2.built && s3.built && s4.built;
    if (!out.built) {
        CleanseMonoStep(s0); CleanseMonoStep(s1); CleanseMonoStep(s2);
        CleanseMonoStep(s3); CleanseMonoStep(s4);
        return out;
    }

    // ---- Per-step OWN validity + per-end C_k live-wire bindings. ----
    out.s0_trace_ok = s0.trace_ok; out.s0_parent_bound = s0.parent_bound; out.s0_child_bound = s0.child_bound;
    out.s1_trace_ok = s1.trace_ok; out.s1_parent_bound = s1.parent_bound; out.s1_child_bound = s1.child_bound;
    out.s2_trace_ok = s2.trace_ok; out.s2_parent_bound = s2.parent_bound; out.s2_child_bound = s2.child_bound;
    out.s3_trace_ok = s3.trace_ok; out.s3_parent_bound = s3.parent_bound; out.s3_child_bound = s3.child_bound;
    out.s4_trace_ok = s4.trace_ok; out.s4_parent_bound = s4.parent_bound; out.s4_child_bound = s4.child_bound;

    // ---- C_seed anti-splice (step0 seed-anchored master, in-circuit live-wire). ----
    out.cseed_ok = s0.cseed_ok;
    out.c_seed = s0.c_seed;
    out.seed_len = s0.seed_len;

    // ---- THE FOUR MONOLITHIC BOUNDARIES: IN-CIRCUIT register-equalities between the
    //      ALREADY-EXPOSED registers. REPLACE the SEGMENT public-journal C_k byte
    //      compares (a4d VerifyChain [2]). LOAD-BEARING. ----
    out.boundary_b0 = BoundaryRegEqualAtRows(s0.trace, s0.child_row, s1.trace, s1.parent_row);
    out.boundary_b1 = BoundaryRegEqualAtRows(s1.trace, s1.child_row, s2.trace, s2.parent_row);
    out.boundary_b2 = BoundaryRegEqualAtRows(s2.trace, s2.child_row, s3.trace, s3.parent_row);
    out.boundary_b3 = BoundaryRegEqualAtRows(s3.trace, s3.child_row, s4.trace, s4.parent_row);

    // ---- MEASUREMENT-ONLY journals: the values, NOT the enforcers. ----
    out.seed_ck = s0.ck_parent;   // seed-side anchor C_k(master)
    out.leaf_ck = s4.ck_child;    // leaf endpoint C_k (== ComputeCk(leaf))
    out.leaf_priv = s4.child_key; // the wallet leaf m/84'/0'/0'/0/0
    out.boundary_key_b0 = s1.parent_key;
    out.boundary_key_b1 = s2.parent_key;
    out.boundary_key_b2 = s3.parent_key;
    out.boundary_key_b3 = s4.parent_key;
    // LEAF-HANDOFF SURFACE: step4's child key register lanes (pack8_BE(COL_C2_KI), tied
    // to the live register by s4_child_bound). The end-to-end composite reads this to
    // enforce the leaf-handoff register-equality against the leaf-binding's leaf-key
    // register. The equality is NOT decided at this layer (the leaf's k*G register lives
    // in a separate circuit) — leaf_handoff_in_circuit stays false HERE by design.
    out.step4_child_input_lanes = s4.child_input_lanes;
    out.leaf_handoff_in_circuit = false; // enforced ONE layer up (see qd4_verifier end-to-end)

    out.composite_ok =
        out.s0_trace_ok && out.s1_trace_ok && out.s2_trace_ok && out.s3_trace_ok && out.s4_trace_ok &&
        out.s0_parent_bound && out.s0_child_bound &&
        out.s1_parent_bound && out.s1_child_bound &&
        out.s2_parent_bound && out.s2_child_bound &&
        out.s3_parent_bound && out.s3_child_bound &&
        out.s4_parent_bound && out.s4_child_bound &&
        out.cseed_ok &&
        out.boundary_b0 && out.boundary_b1 && out.boundary_b2 && out.boundary_b3;

    CleanseMonoStep(s0); CleanseMonoStep(s1); CleanseMonoStep(s2);
    CleanseMonoStep(s3); CleanseMonoStep(s4);
    return out;
}

bool Monolithic5StepBoundarySpliceRejected_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32, uint32_t index0,
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2,
    std::span<const unsigned char> k_par3_32, std::span<const unsigned char> c_par3_32, uint32_t index3,
    std::span<const unsigned char> k_par4_32, std::span<const unsigned char> c_par4_32, uint32_t index4,
    uint32_t which_boundary,
    std::span<const unsigned char> wrong_par_32, std::span<const unsigned char> wrong_chain_32)
{
    if (which_boundary > 3) return false;
    if (wrong_par_32.size() != 32 || wrong_chain_32.size() != 32) return false;

    // (1) HONEST composite is native-green.
    const Monolithic5StepResult honest = SelfCheckMonolithic5StepFull_TESTONLY(
        wallet_seed, binding32, index0, k_par1_32, c_par1_32, index1,
        k_par2_32, c_par2_32, index2, k_par3_32, c_par3_32, index3, k_par4_32, c_par4_32, index4);
    if (!honest.composite_ok) return false;

    // (2) SPLICE: rebuild ONLY boundary `which_boundary`'s PARENT-side step from a
    //     DECOUPLED parent (wrong_par/wrong_chain — a real, self-consistent derivation).
    //     Its OWN sub-trace stays valid AND its parent C_k stays self-bound; but the
    //     honest child register != the decoupled parent register, so the IN-CIRCUIT
    //     boundary register-equality REJECTS. ISOLATION: everything else stays valid.
    MonoStep child, parent;
    const bool built = BuildMonoBoundaryPair(
        which_boundary, wallet_seed, binding32, index0, k_par1_32, c_par1_32, index1,
        k_par2_32, c_par2_32, index2, k_par3_32, c_par3_32, index3, index4,
        wrong_par_32, wrong_chain_32, child, parent);

    const bool subtraces_valid = built && child.trace_ok && parent.trace_ok &&
                                 child.child_bound && parent.parent_bound;
    const bool boundary_rejects = built &&
        !BoundaryRegEqualAtRows(child.trace, child.child_row, parent.trace, parent.parent_row);

    CleanseMonoStep(child); CleanseMonoStep(parent);
    return subtraces_valid && boundary_rejects;
}

bool Monolithic5StepMinimalDiffSpliceRejected_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32, uint32_t index0,
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2,
    std::span<const unsigned char> k_par3_32, std::span<const unsigned char> c_par3_32, uint32_t index3,
    std::span<const unsigned char> k_par4_32, std::span<const unsigned char> c_par4_32, uint32_t index4,
    uint32_t which_boundary)
{
    if (which_boundary > 3) return false;

    // Pick boundary `which_boundary`'s HONEST parent-side inputs (the parent step's own
    // (k_par, c_par)): b0->step1(k1,c1), b1->step2(k2,c2), b2->step3(k3,c3), b3->step4(k4,c4).
    std::span<const unsigned char> pk, pc;
    switch (which_boundary) {
        case 0: pk = k_par1_32; pc = c_par1_32; break;
        case 1: pk = k_par2_32; pc = c_par2_32; break;
        case 2: pk = k_par3_32; pc = c_par3_32; break;
        case 3: pk = k_par4_32; pc = c_par4_32; break;
        default: return false;
    }

    MonoStep child, parent;
    const bool built = BuildMonoBoundaryPair(
        which_boundary, wallet_seed, binding32, index0, k_par1_32, c_par1_32, index1,
        k_par2_32, c_par2_32, index2, k_par3_32, c_par3_32, index3, index4,
        pk, pc, child, parent);
    if (!built) { CleanseMonoStep(child); CleanseMonoStep(parent); return false; }

    const uint32_t rc = child.child_row, rp = parent.parent_row;

    // (0) the HONEST boundary holds.
    const bool honest_ok = BoundaryRegEqualAtRows(child.trace, rc, parent.trace, rp);

    // (a) SINGLE-LANE +1 on one COL_KPAR limb (parent, word/HB high-low layout) -> REJECT.
    TraceCols pa = parent.trace;
    pa[COL_KPAR + 0 * HB + 0][rp] = pa[COL_KPAR + 0 * HB + 0][rp] + Fp(1);
    const bool a_rejects = !BoundaryRegEqualAtRows(child.trace, rc, pa, rp);

    // (b) SINGLE-LANE +1 on one COL_C2_KI limb (child, sequential-MSB layout) -> REJECT.
    TraceCols cb = child.trace;
    cb[COL_C2_KI + 0][rc] = cb[COL_C2_KI + 0][rc] + Fp(1);
    const bool b_rejects = !BoundaryRegEqualAtRows(cb, rc, parent.trace, rp);

    // (c) HIGH-LOW-HALF swap on one COL_KPAR word whose halves DIFFER -> REJECT. This is
    //     the cross-layout probe: if the mapping were high/low-agnostic (the bug), the swap
    //     would pass. Find a word with distinct halves (guaranteed for a real 256-bit key).
    uint32_t sw = 4;
    for (uint32_t w = 0; w < 4; ++w) {
        if (parent.trace[COL_KPAR + w * HB + 0][rp] != parent.trace[COL_KPAR + w * HB + 1][rp]) { sw = w; break; }
    }
    bool c_rejects = false;
    if (sw < 4) {
        TraceCols pc2 = parent.trace;
        std::swap(pc2[COL_KPAR + sw * HB + 0][rp], pc2[COL_KPAR + sw * HB + 1][rp]);
        c_rejects = !BoundaryRegEqualAtRows(child.trace, rc, pc2, rp);
        for (auto& col : pc2) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    }

    for (auto& col : pa) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    for (auto& col : cb) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    CleanseMonoStep(child); CleanseMonoStep(parent);
    return honest_ok && a_rejects && b_rejects && (sw < 4) && c_rejects;
}

// ===========================================================================
// The FIRST COMPOSITE STARK (the 2-step monolithic composite).
// Folds step1 + step2 seg-2H traces SIDE-BY-SIDE into ONE
// committed composite trace (W = 2*CKD_NUM_COLUMNS columns x S2_N rows) and
// expresses the 2-step native composite boundary register-equality as an AIR PAIRED-COLUMN
// BOUNDARY CONSTRAINT. PURE COMPOSITION: each band reuses the segment's own
// EmitConstraints VERBATIM (independent FS coefficient blocks); the boundary is a
// NEW composition-layer constraint over already-exposed columns. See ckd_air.h.
// ===========================================================================
namespace {

//! Composite shape: two seg-2H bands side-by-side. Left band = step1 columns
//! [0, CKD_NUM_COLUMNS); right band = step2 columns [CKD_NUM_COLUMNS, 2*..).
constexpr uint32_t COMP_COLUMNS = 2 * CKD_NUM_COLUMNS;   // 2882 (the folded width W)
constexpr uint32_t COMP_N = S2_N;                        // 512 (seg-2 trace length)
constexpr uint8_t COMPOSITE_PROOF_MAGIC[4] = {'S', 'T', 'K', 'C'}; // STK-Composite
constexpr uint8_t COMPOSITE_PROOF_VERSION = 0x01;
constexpr char COMPOSITE_TRANSCRIPT_TAG[] = "QSAVE/v1/ckd-air-m2a-composite-2step-transcript";

//! Composite public journal (two seg-2H bands). Self-contained in the proof; the
//! verifier rebuilds each band's boundary + controls + the transcript from it.
struct CompPublic {
    uint32_t index1{0}, index2{0};
    std::array<unsigned char, 32> kpar1{}, cpar1{}, ki1{}, ir1{};
    std::array<unsigned char, 32> kpar2{}, cpar2{}, ki2{}, ir2{};
};

//! A same-row PAIRED-COLUMN boundary equality: residual = T[col_a] - T[col_b],
//! quotient / (x - g^row). The STARK analog of MonoBoundaryRegEqual (NEW composite
//! -layer constraint; touches no segment AIR). col_a in the left band, col_b in the
//! right band (offset by CKD_NUM_COLUMNS).
struct PairBoundary { uint32_t row; uint32_t col_a; uint32_t col_b; Fp coeff; };

//! The 8 composite boundary equality points: left-band child key register COL_C2_KI
//! @ S2_ROW_CHILD equals right-band parent key register COL_KPAR @ S2_ROW_CHILD, using
//! the SAME word/HB high-low lane mapping as MonoBoundaryRegEqual (child lane 2w ==
//! KPAR(w,1) high half; child lane 2w+1 == KPAR(w,0) low half).
std::vector<PairBoundary> BuildCompositePairs(const std::vector<Fp>& bc, size_t base)
{
    std::vector<PairBoundary> out;
    size_t k = base;
    for (uint32_t w = 0; w < 4; ++w) {
        out.push_back({S2_ROW_CHILD, COL_C2_KI + 2 * w,
                       CKD_NUM_COLUMNS + COL_KPAR + w * HB + 1, bc[k++]});
        out.push_back({S2_ROW_CHILD, COL_C2_KI + 2 * w + 1,
                       CKD_NUM_COLUMNS + COL_KPAR + w * HB + 0, bc[k++]});
    }
    return out;
}

//! Rebuild one band's seg-2H boundary points (public: the SAME BuildSeg2Boundary the
//! prover used, reconstructed from the public journal scalars + the hardened plan).
bool RebuildBandBoundary(const std::array<unsigned char, 32>& kpar,
                         const std::array<unsigned char, 32>& cpar,
                         const std::array<unsigned char, 32>& ki,
                         const std::array<unsigned char, 32>& irp,
                         uint32_t index, std::vector<BoundaryPoint>& out)
{
    Seg2Plan p;
    if (!BuildSeg2hPlan(index, p)) return false;
    Seg2Witness w;
    std::memcpy(w.kpar, kpar.data(), 32);
    std::memcpy(w.cpar, cpar.data(), 32);
    std::memcpy(w.ki, ki.data(), 32);
    std::memcpy(w.irp, irp.data(), 32);
    out = BuildSeg2Boundary(p, w);
    return true;
}

//! Absorb the composite public preamble (domain-separated tag, binding, shape, both
//! indices, and ALL EIGHT public journal scalars) — binds every challenge to the
//! full composite statement, the STK discipline.
void AbsorbCompPreamble(FiatShamirChannel& ch, std::span<const unsigned char> binding32,
                        const CompPublic& pub)
{
    ch.Absorb(reinterpret_cast<const unsigned char*>(COMPOSITE_TRANSCRIPT_TAG),
              sizeof(COMPOSITE_TRANSCRIPT_TAG) - 1);
    ch.Absorb(binding32.data(), binding32.size());
    const unsigned char nb[4] = {static_cast<unsigned char>(COMP_N & 0xFF),
                                 static_cast<unsigned char>((COMP_N >> 8) & 0xFF),
                                 static_cast<unsigned char>((COMP_N >> 16) & 0xFF),
                                 static_cast<unsigned char>((COMP_N >> 24) & 0xFF)};
    ch.Absorb(nb, 4);
    for (uint32_t ix : {pub.index1, pub.index2}) {
        const unsigned char b[4] = {static_cast<unsigned char>(ix & 0xFF),
                                    static_cast<unsigned char>((ix >> 8) & 0xFF),
                                    static_cast<unsigned char>((ix >> 16) & 0xFF),
                                    static_cast<unsigned char>((ix >> 24) & 0xFF)};
        ch.Absorb(b, 4);
    }
    for (const auto* s : {&pub.kpar1, &pub.cpar1, &pub.ki1, &pub.ir1,
                          &pub.kpar2, &pub.cpar2, &pub.ki2, &pub.ir2})
        ch.Absorb(s->data(), 32);
}

//! Squeeze the composite coefficients: 2 x NumTransitionConstraints() transition
//! coefficients (an INDEPENDENT block per band) + num_boundary boundary coefficients
//! (band1 singles, band2 singles, then the 8 composite pairs).
struct CompCoeffs { std::vector<Fp> tc; std::vector<Fp> bc; };
void SqueezeCompCoeffs(FiatShamirChannel& ch, uint32_t num_boundary, CompCoeffs& c)
{
    c.tc.resize(2u * NumTransitionConstraints());
    for (auto& v : c.tc) v = ch.SqueezeField();
    c.bc.resize(num_boundary);
    for (auto& v : c.bc) v = ch.SqueezeField();
}

//! Assemble the composite single-column boundary list (band1 as-is, band2 offset by
//! CKD_NUM_COLUMNS) with FS coefficients, and the 8 composite pair points. `bc` is the
//! squeezed boundary-coefficient block. Order is FIXED (prover == verifier).
void AssembleCompBoundary(const std::vector<BoundaryPoint>& b1, const std::vector<BoundaryPoint>& b2,
                          const std::vector<Fp>& bc,
                          std::vector<BoundaryPoint>& singles, std::vector<PairBoundary>& pairs)
{
    singles.clear();
    singles.reserve(b1.size() + b2.size());
    size_t k = 0;
    for (const auto& bp : b1) singles.push_back({bp.row, bp.col, bp.expected, bc[k++]});
    for (const auto& bp : b2) singles.push_back({bp.row, bp.col + CKD_NUM_COLUMNS, bp.expected, bc[k++]});
    pairs = BuildCompositePairs(bc, k); // consumes the final 8 coefficients
}

} // namespace

// ---------------------------------------------------------------------------
// Zero-knowledge trace blinding for the composite prover. A pure
// COMMIT-LAYER wrap (INTT -> mask -> LDE) over columns ALREADY exposed by the 2-step composite STARK;
// touches no existing AIR. The mask r_c(x)*(x^COMP_N - 1) vanishes on the trace
// domain H (the COMP_N-th roots of unity), so every band's EmitConstraints, the
// composite paired-column boundary and CheckSeg2Trace still hold on H and the
// verifier is byte-for-byte unchanged; off-domain the 29 openings of every column
// become a uniform, witness-independent vector (the 29 x (B+1) rank argument).
// Mirrors ec_complete_air's KgDeriveBlindKey / N-parameterized KgBlindColumn
// with N fixed to COMP_N=512 (NOT the seg BlindColumn, which hardcodes N=1024).
// ---------------------------------------------------------------------------
namespace {

// Dominant masked DEEP-composition term is the seg-2 base-4 crumb booleanity
// (total degree D=4) on a masked column of degree COMP_N+B: deg(Q) = 4(COMP_N+B)
// - COMP_N = 3*COMP_N + 4*B, which must stay under the FRI bound
// MAX_CONSTRAINT_DEGREE*COMP_N (evaluates 1792 < 4096, wide margin).
static_assert(3u * COMP_N + 4u * CKD_BLIND_DEGREE < stark::MAX_CONSTRAINT_DEGREE * COMP_N,
              "composite mask degree within FRI bound");

//! Derive the per-proof composite blinding key from the FULL public statement AND
//! the SECRET keying material LAST. CSHA512 over: tag || binding ||
//! LE32(COMP_N) || LE32(COMP_COLUMNS) || LE32(index1) || LE32(index2) || then the
//! secrets k_par1||c_par1||k_par2||c_par2. Deterministic PRF; hiding is
//! computational under CSHA512.
void CompDeriveBlindKey(std::span<const unsigned char> binding32, uint32_t index1, uint32_t index2,
                        std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32,
                        std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32,
                        unsigned char out64[64])
{
    static const char kTag[] = "QSAVE/v1/mono-composite-blind/v1";
    CSHA512 h;
    h.Write(reinterpret_cast<const unsigned char*>(kTag), sizeof(kTag) - 1);
    h.Write(binding32.data(), binding32.size());
    auto wr32 = [&](uint32_t v) {
        const unsigned char b[4] = {static_cast<unsigned char>(v & 0xFF), static_cast<unsigned char>((v >> 8) & 0xFF),
                                    static_cast<unsigned char>((v >> 16) & 0xFF), static_cast<unsigned char>((v >> 24) & 0xFF)};
        h.Write(b, 4);
    };
    wr32(COMP_N);
    wr32(COMP_COLUMNS);
    wr32(index1);
    wr32(index2);
    h.Write(k_par1_32.data(), k_par1_32.size()); // secret keying material LAST
    h.Write(c_par1_32.data(), c_par1_32.size());
    h.Write(k_par2_32.data(), k_par2_32.size());
    h.Write(c_par2_32.data(), c_par2_32.size());
    h.Finalize(out64);
}

//! Mask a committed composite column's coefficient vector in place (after INTT,
//! before LDE): M_c = P_c + r_c(x)*(x^COMP_N - 1), r_c an independent per-column
//! HMAC-SHA512 PRF stream (col fed into the HMAC msg). Verbatim KgBlindColumn body
//! with N fixed to COMP_N=512, B = CKD_BLIND_DEGREE=64.
void CompBlindColumn(std::vector<Fp>& coeffs, const unsigned char blind_key[64], uint32_t col)
{
    const uint32_t N = COMP_N;
    const uint32_t B = CKD_BLIND_DEGREE;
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

} // namespace

MonoComposite2StepStark MonoComposite2StepStarkProve_TESTONLY(
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2,
    std::span<const unsigned char> binding32,
    std::span<const unsigned char> wrong_par2_32,
    std::span<const unsigned char> wrong_chain2_32,
    bool blind,
    std::vector<uint32_t>* blinded_cols_out)
{
    MonoComposite2StepStark out{};
    out.rows = COMP_N;
    out.columns = COMP_COLUMNS;
    if (k_par1_32.size() != 32 || c_par1_32.size() != 32 ||
        k_par2_32.size() != 32 || c_par2_32.size() != 32 || binding32.size() != 32) return out;
    if ((index1 & 0x80000000u) == 0 || (index2 & 0x80000000u) == 0) return out; // both DeeperHardened

    const bool splice = !wrong_par2_32.empty();
    if (splice && (wrong_par2_32.size() != 32 || wrong_chain2_32.size() != 32)) return out;
    std::span<const unsigned char> kp2 = splice ? wrong_par2_32 : k_par2_32;
    std::span<const unsigned char> cc2 = splice ? wrong_chain2_32 : c_par2_32;

    // ---- Build both seg-2H bands via the EXISTING BuildSeg2hFull path (UNCHANGED). ----
    Seg2Plan p1, p2; Seg2Witness w1, w2;
    TraceCols c1, c2, t1, t2; std::vector<BoundaryPoint> b1, b2;
    if (!BuildSeg2hFull(k_par1_32, c_par1_32, index1, p1, w1, c1, t1, b1)) return out;
    if (!BuildSeg2hFull(kp2, cc2, index2, p2, w2, c2, t2, b2)) return out;

    // ---- Public journal reflects the COMMITTED trace (splice: band2 = the decoupled parent). ----
    CompPublic pub;
    pub.index1 = index1; pub.index2 = index2;
    std::memcpy(pub.kpar1.data(), k_par1_32.data(), 32);
    std::memcpy(pub.cpar1.data(), c_par1_32.data(), 32);
    std::memcpy(pub.ki1.data(), w1.ki, 32);  std::memcpy(pub.ir1.data(), w1.irp, 32);
    std::memcpy(pub.kpar2.data(), kp2.data(), 32);
    std::memcpy(pub.cpar2.data(), cc2.data(), 32);
    std::memcpy(pub.ki2.data(), w2.ki, 32);  std::memcpy(pub.ir2.data(), w2.irp, 32);

    // ---- Honest self-check (both sub-traces valid; boundary register-equality). A splice
    //      build keeps both sub-traces valid but skips the boundary equality (it is FALSE,
    //      by design) so the proof is produced with a VIOLATED composite boundary. ----
    const bool s1 = CheckSeg2Trace(t1, c1, b1);
    const bool s2 = CheckSeg2Trace(t2, c2, b2);
    const bool eq = MonoBoundaryRegEqual(t1, t2);
    out.honest_self_check = s1 && s2 && eq;
    if (!s1 || !s2) return out;                 // both bands must be individually valid always
    if (!splice && !eq) return out;             // honest build requires the boundary to hold

    // Byte-stable boundary measurement: the shared key (band0 child == band1 parent, honest)
    // and its C_k — MEASUREMENT-ONLY (the enforcer is the STARK paired-column boundary).
    std::memcpy(out.boundary_key.data(), w1.ki, 32);
    {
        const auto ck = eccomplete::ComputeCk(out.boundary_key);
        std::copy(ck.begin(), ck.end(), out.ck_boundary.begin());
    }

    // ---- Fold: composite trace = [ band0 columns | band1 columns ], controls likewise. ----
    TraceCols trace(COMP_COLUMNS);
    for (uint32_t c = 0; c < CKD_NUM_COLUMNS; ++c) { trace[c] = std::move(t1[c]); trace[CKD_NUM_COLUMNS + c] = std::move(t2[c]); }
    TraceCols ctrl(2u * NUM_CTRL);
    for (uint32_t c = 0; c < NUM_CTRL; ++c) { ctrl[c] = std::move(c1[c]); ctrl[NUM_CTRL + c] = std::move(c2[c]); }

    auto cleanse_trace = [&trace]() { for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp)); };

    const uint32_t FRI_LAYERS = CanonicalFriLayers(COMP_N);
    const uint64_t LDE = static_cast<uint64_t>(COMP_N) * CKD_BLOWUP_FACTOR;
    const Fp omega_trace = Fp::RootOfUnity(COMP_N);
    const Fp coset_shift = Fp(Fp::GENERATOR);

    // ---- Trace blinding: derive the per-proof blind key from the ACTUALLY-COMMITTED band
    //      material. A splice build commits the DECOUPLED parent in band2, so key the
    //      mask on kp2/cc2 (the spliced values) — NOT the honest k_par2/c_par2 — so the
    //      mask matches the committed trace and the round-trip stays consistent. ----
    unsigned char blind_key[64];
    if (blind) CompDeriveBlindKey(binding32, index1, index2, k_par1_32, c_par1_32, kp2, cc2, blind_key);
    std::vector<char> did_blind;
    if (blind && blinded_cols_out) did_blind.assign(COMP_COLUMNS, 0);

    // ---- LDE of every committed column. Trace blinding masks each column AFTER INTT / BEFORE
    //      LDE; the mask vanishes on the trace domain H so constraints are unchanged. ----
    std::vector<std::vector<Fp>> trace_polys(COMP_COLUMNS), lde(COMP_COLUMNS);
    ParallelFor(COMP_COLUMNS, 2, [&](uint64_t cb, uint64_t ce) {
        for (uint64_t col = cb; col < ce; ++col) {
            trace_polys[col] = trace[col];
            stark::INTT(trace_polys[col], omega_trace);
            if (blind) {
                CompBlindColumn(trace_polys[col], blind_key, static_cast<uint32_t>(col));
                if (blinded_cols_out) did_blind[col] = 1;
            }
            lde[col] = stark::EvaluateOnCoset(trace_polys[col], static_cast<uint32_t>(LDE), coset_shift);
        }
    });
    if (blind) memory_cleanse(blind_key, 64);
    if (blind && blinded_cols_out) {
        blinded_cols_out->clear();
        for (uint32_t c = 0; c < COMP_COLUMNS; ++c) if (did_blind[c]) blinded_cols_out->push_back(c);
    }
    std::vector<std::vector<Fp>> ctrl_polys(2u * NUM_CTRL), ctrl_lde(2u * NUM_CTRL);
    ParallelFor(2u * NUM_CTRL, 2, [&](uint64_t cb, uint64_t ce) {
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

    // ---- Commit the composite trace (COMP_COLUMNS-wide leaves). ----
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> trace_leaves(LDE);
    ParallelFor(LDE, 1u << 14, [&](uint64_t b, uint64_t e) {
        std::vector<Fp> leaf(COMP_COLUMNS);
        for (uint64_t i = b; i < e; ++i) {
            for (uint32_t col = 0; col < COMP_COLUMNS; ++col) leaf[col] = lde[col][i];
            trace_leaves[i] = PoseidonHash(leaf.data(), COMP_COLUMNS);
        }
    });
    MerkleTree trace_tree = BuildMerkleParallel(trace_leaves);
    trace_leaves.clear(); trace_leaves.shrink_to_fit();

    // ---- Fiat-Shamir: preamble + trace root -> transition/boundary coefficients. ----
    FiatShamirChannel channel;
    AbsorbCompPreamble(channel, binding32, pub);
    channel.AbsorbDigest(trace_tree.Root());
    const uint32_t num_boundary = static_cast<uint32_t>(b1.size() + b2.size() + 8);
    CompCoeffs coeffs;
    SqueezeCompCoeffs(channel, num_boundary, coeffs);
    std::vector<BoundaryPoint> singles; std::vector<PairBoundary> pairs;
    AssembleCompBoundary(b1, b2, coeffs.bc, singles, pairs);
    const uint32_t NT = NumTransitionConstraints();

    // ---- Constraint composition over the LDE: BOTH bands' EmitConstraints (independent
    //      coefficient blocks) + the single-column boundaries + the composite pair boundary. ----
    const Fp omega_lde = Fp::RootOfUnity(LDE);
    std::vector<Fp> zh_inv(CKD_BLOWUP_FACTOR);
    {
        const Fp shift_n = coset_shift.Pow(COMP_N);
        const Fp w_n = omega_lde.Pow(COMP_N);
        Fp acc = shift_n;
        for (uint32_t k = 0; k < CKD_BLOWUP_FACTOR; ++k) { zh_inv[k] = acc - Fp::One(); acc = acc * w_n; }
        BatchInverse(zh_inv);
    }

    std::vector<Fp> constraint_lde(LDE, Fp::Zero());
    {
        constexpr uint64_t CHUNK = 1u << 14;
        const uint64_t num_chunks = (LDE + CHUNK - 1) / CHUNK;
        ParallelFor(num_chunks, 2, [&](uint64_t cb, uint64_t ce) {
            std::vector<Fp> xs(CHUNK), denom(CHUNK);
            std::vector<Fp> curL(CKD_NUM_COLUMNS), nxtL(CKD_NUM_COLUMNS);
            std::vector<Fp> curR(CKD_NUM_COLUMNS), nxtR(CKD_NUM_COLUMNS);
            std::vector<Fp> ctvL(NUM_CTRL), ctvR(NUM_CTRL);
            for (uint64_t chunk_idx = cb; chunk_idx < ce; ++chunk_idx) {
                const uint64_t begin = chunk_idx * CHUNK;
                const uint64_t end = std::min(LDE, begin + CHUNK);
                const uint64_t n = end - begin;
                Fp x = coset_shift * omega_lde.Pow(begin);
                for (uint64_t j = 0; j < n; ++j) { xs[j] = x; x = x * omega_lde; }
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j;
                    const uint64_t next_i = (i + CKD_BLOWUP_FACTOR) % LDE;
                    for (uint32_t c = 0; c < CKD_NUM_COLUMNS; ++c) {
                        curL[c] = lde[c][i];                    nxtL[c] = lde[c][next_i];
                        curR[c] = lde[CKD_NUM_COLUMNS + c][i];  nxtR[c] = lde[CKD_NUM_COLUMNS + c][next_i];
                    }
                    for (uint32_t c = 0; c < NUM_CTRL; ++c) { ctvL[c] = ctrl_lde[c][i]; ctvR[c] = ctrl_lde[NUM_CTRL + c][i]; }
                    RowView vL{curL.data(), nxtL.data(), ctvL.data()};
                    CompositionVisitor compL{coeffs.tc.data()};        // band0 coefficient block
                    EmitConstraints(vL, compL);                        // segment AIR, VERBATIM
                    RowView vR{curR.data(), nxtR.data(), ctvR.data()};
                    CompositionVisitor compR{coeffs.tc.data() + NT};   // band1 coefficient block
                    EmitConstraints(vR, compR);                        // segment AIR, VERBATIM
                    constraint_lde[i] = (compL.acc + compR.acc) * zh_inv[i % CKD_BLOWUP_FACTOR];
                }
                for (const BoundaryPoint& bp : singles) {
                    const Fp point = omega_trace.Pow(bp.row);
                    for (uint64_t j = 0; j < n; ++j) denom[j] = xs[j] - point;
                    BatchInverse(std::span<Fp>(denom.data(), n));
                    for (uint64_t j = 0; j < n; ++j) {
                        const uint64_t i = begin + j;
                        constraint_lde[i] = constraint_lde[i] + bp.coeff * (lde[bp.col][i] - bp.expected) * denom[j];
                    }
                }
                for (const PairBoundary& pp : pairs) {   // the NEW composite-layer boundary equality
                    const Fp point = omega_trace.Pow(pp.row);
                    for (uint64_t j = 0; j < n; ++j) denom[j] = xs[j] - point;
                    BatchInverse(std::span<Fp>(denom.data(), n));
                    for (uint64_t j = 0; j < n; ++j) {
                        const uint64_t i = begin + j;
                        constraint_lde[i] = constraint_lde[i] + pp.coeff * (lde[pp.col_a][i] - lde[pp.col_b][i]) * denom[j];
                    }
                }
            }
        });
    }

    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> constraint_leaves(LDE);
    ParallelFor(LDE, 1u << 14, [&](uint64_t b, uint64_t e) {
        for (uint64_t i = b; i < e; ++i) constraint_leaves[i] = PoseidonHash(&constraint_lde[i], 1);
    });
    MerkleTree constraint_tree = BuildMerkleParallel(constraint_leaves);
    constraint_leaves.clear(); constraint_leaves.shrink_to_fit();

    channel.AbsorbDigest(constraint_tree.Root());
    const Fp z = channel.SqueezeField();
    const Fp z_g = z * omega_trace;

    std::vector<std::vector<Fp>> ood_trace(2, std::vector<Fp>(COMP_COLUMNS));
    ParallelFor(COMP_COLUMNS, 2, [&](uint64_t cb, uint64_t ce) {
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

    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < COMP_COLUMNS; ++c) channel.AbsorbFp(ood_trace[f][c]);
    channel.AbsorbFp(ood_constraint);

    std::vector<Fp> alphas(COMP_COLUMNS), betas(COMP_COLUMNS);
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
                    for (uint32_t c = 0; c < COMP_COLUMNS; ++c) {
                        val = val + alphas[c] * (lde[c][i] - ood_trace[0][c]) * dz[j];
                        val = val + betas[c] * (lde[c][i] - ood_trace[1][c]) * dzg[j];
                    }
                    val = val + gamma * (constraint_lde[i] - ood_constraint) * dz[j];
                    deep_evals[i] = val;
                }
            }
        });
    }

    // ---- FRI. ----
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
    if (!stark::FinalFriPolynomialLength(static_cast<uint32_t>(cur_size), CKD_BLOWUP_FACTOR, final_poly_len)) {
        cleanse_all();
        return out;
    }
    std::vector<Fp> fri_final = cur_evals;
    stark::INTT(fri_final, Fp::RootOfUnity(cur_size));
    for (uint32_t i = 0; i < final_poly_len; ++i) channel.AbsorbFp(fri_final[i]);

    uint64_t grinding_nonce = 0;
    while (channel.GrindingZeroBits(grinding_nonce) < CKD_GRINDING_BITS) ++grinding_nonce;
    channel.AbsorbGrindingNonce(grinding_nonce);

    std::vector<uint64_t> query_indices;
    query_indices.reserve(CKD_NUM_QUERIES);
    while (query_indices.size() < CKD_NUM_QUERIES) {
        const uint64_t idx = channel.SqueezeIndex(LDE);
        bool dup = false;
        for (uint64_t prev : query_indices) if (prev == idx) { dup = true; break; }
        if (!dup) query_indices.push_back(idx);
    }

    // ---- Serialize the self-contained composite proof. ----
    std::vector<unsigned char> proof;
    for (uint8_t b : COMPOSITE_PROOF_MAGIC) proof.push_back(b);
    WriteU8(proof, COMPOSITE_PROOF_VERSION);
    WriteU32LE(proof, COMP_N);
    WriteU32LE(proof, COMP_COLUMNS);
    WriteU32LE(proof, CKD_BLOWUP_FACTOR);
    WriteU32LE(proof, CKD_NUM_QUERIES);
    WriteU32LE(proof, FRI_LAYERS);
    WriteU64LE(proof, grinding_nonce);
    WriteU32LE(proof, pub.index1);
    WriteU32LE(proof, pub.index2);
    for (const auto* s : {&pub.kpar1, &pub.cpar1, &pub.ki1, &pub.ir1,
                          &pub.kpar2, &pub.cpar2, &pub.ki2, &pub.ir2})
        proof.insert(proof.end(), s->begin(), s->end());
    WriteDigest(proof, trace_tree.Root());
    WriteDigest(proof, constraint_tree.Root());
    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < COMP_COLUMNS; ++c) WriteFp(proof, ood_trace[f][c]);
    WriteFp(proof, ood_constraint);
    for (uint32_t i = 0; i < FRI_LAYERS; ++i) WriteDigest(proof, fri_roots[i]);
    for (uint32_t i = 0; i < final_poly_len; ++i) WriteFp(proof, fri_final[i]);
    for (uint32_t q = 0; q < CKD_NUM_QUERIES; ++q) {
        const uint64_t idx = query_indices[q];
        for (uint32_t c = 0; c < COMP_COLUMNS; ++c) WriteFp(proof, lde[c][idx]);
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

    cleanse_all();
    out.built = true;
    out.proof_bytes = proof.size();
    out.proof = std::move(proof);
    return out;
}

namespace {

//! Deserialize a composite STARK proof into a CkdStarkProof container (reused for the
//! STARK fields) + the composite public journal. Fail-closed; rejects trailing bytes.
bool DeserializeCompositeProof(std::span<const unsigned char> data, CkdStarkProof& cp, CompPublic& pub)
{
    if (data.size() > CKD_MAX_PROOF_BYTES) return false;
    CkdProofReader reader(data);
    unsigned char magic[4];
    if (!reader.ReadBytes(magic, 4)) return false;
    if (std::memcmp(magic, COMPOSITE_PROOF_MAGIC, 4) != 0) return false;
    uint8_t version = 0;
    if (!reader.ReadU8(version) || version != COMPOSITE_PROOF_VERSION) return false;
    if (!reader.ReadU32LE(cp.trace_length)) return false;
    if (!reader.ReadU32LE(cp.num_columns)) return false;
    if (!reader.ReadU32LE(cp.blowup_factor)) return false;
    if (!reader.ReadU32LE(cp.num_queries)) return false;
    if (!reader.ReadU32LE(cp.fri_layers)) return false;
    if (!reader.ReadU64LE(cp.grinding_nonce)) return false;
    // Pinned composite shape.
    if (cp.trace_length != COMP_N || cp.num_columns != COMP_COLUMNS ||
        cp.blowup_factor != CKD_BLOWUP_FACTOR || cp.num_queries != CKD_NUM_QUERIES ||
        cp.fri_layers != CanonicalFriLayers(COMP_N)) return false;
    if (!reader.ReadU32LE(pub.index1)) return false;
    if (!reader.ReadU32LE(pub.index2)) return false;
    if ((pub.index1 & 0x80000000u) == 0 || (pub.index2 & 0x80000000u) == 0) return false;
    for (auto* s : {&pub.kpar1, &pub.cpar1, &pub.ki1, &pub.ir1,
                    &pub.kpar2, &pub.cpar2, &pub.ki2, &pub.ir2})
        if (!reader.ReadBytes(s->data(), 32)) return false;

    if (!reader.ReadDigest(cp.trace_commitment)) return false;
    if (!reader.ReadDigest(cp.constraint_commitment)) return false;
    cp.ood_trace_evals.assign(2, std::vector<Fp>(cp.num_columns));
    for (int f = 0; f < 2; ++f)
        for (uint32_t c = 0; c < cp.num_columns; ++c)
            if (!reader.ReadFp(cp.ood_trace_evals[f][c])) return false;
    cp.ood_constraint_evals.assign(1, Fp::Zero());
    if (!reader.ReadFp(cp.ood_constraint_evals[0])) return false;

    cp.fri_commitments.resize(cp.fri_layers);
    for (uint32_t i = 0; i < cp.fri_layers; ++i) if (!reader.ReadDigest(cp.fri_commitments[i])) return false;

    const uint64_t lde = static_cast<uint64_t>(cp.trace_length) * cp.blowup_factor;
    uint32_t final_domain = 0;
    if (!stark::FinalFriDomainSize(static_cast<uint32_t>(lde), cp.fri_layers, final_domain)) return false;
    uint32_t final_len = 0;
    if (!stark::FinalFriPolynomialLength(final_domain, cp.blowup_factor, final_len)) return false;
    cp.fri_final_coeffs.resize(final_len);
    for (uint32_t i = 0; i < final_len; ++i) if (!reader.ReadFp(cp.fri_final_coeffs[i])) return false;

    const uint32_t depth = Log2Exact(lde);
    cp.queries.resize(cp.num_queries);
    for (uint32_t q = 0; q < cp.num_queries; ++q) {
        QueryProof& qp = cp.queries[q];
        qp.trace_values.resize(cp.num_columns);
        for (uint32_t c = 0; c < cp.num_columns; ++c) if (!reader.ReadFp(qp.trace_values[c])) return false;
        if (!reader.ReadMerklePathIn(qp.trace_path, depth)) return false;
        if (!reader.ReadFp(qp.constraint_value)) return false;
        if (!reader.ReadMerklePathIn(qp.constraint_path, depth)) return false;
        qp.fri_layers.resize(cp.fri_layers);
        uint32_t fri_depth = depth;
        for (uint32_t layer = 0; layer < cp.fri_layers; ++layer) {
            FriQueryLayer& fl = qp.fri_layers[layer];
            if (!reader.ReadFp(fl.value)) return false;
            if (!reader.ReadFp(fl.sibling_value)) return false;
            fri_depth = (fri_depth > 1) ? fri_depth - 1 : 0;
            if (!reader.ReadMerklePathIn(fl.path, fri_depth)) return false;
        }
    }
    return reader.Remaining() == 0;
}

} // namespace

bool MonoComposite2StepStarkVerify_TESTONLY(std::span<const unsigned char> proof_bytes,
                                            std::span<const unsigned char> binding32)
{
    if (binding32.size() != 32) return false;
    CkdStarkProof cp;
    CompPublic pub;
    if (!DeserializeCompositeProof(proof_bytes, cp, pub)) return false;
    if (cp.queries.size() != cp.num_queries) return false;
    if (cp.ood_trace_evals.size() != 2) return false;
    for (const auto& frame : cp.ood_trace_evals) if (frame.size() != cp.num_columns) return false;
    if (cp.ood_constraint_evals.size() != 1) return false;
    if (cp.fri_commitments.size() != cp.fri_layers) return false;

    // ---- Rebuild the public controls (both bands) + the boundary set from the journal. ----
    Seg2Plan p1, p2;
    if (!BuildSeg2hPlan(pub.index1, p1) || !BuildSeg2hPlan(pub.index2, p2)) return false;
    TraceCols c1, c2;
    BuildSeg2hControls(p1, c1);
    BuildSeg2hControls(p2, c2);
    std::vector<BoundaryPoint> b1, b2;
    if (!RebuildBandBoundary(pub.kpar1, pub.cpar1, pub.ki1, pub.ir1, pub.index1, b1)) return false;
    if (!RebuildBandBoundary(pub.kpar2, pub.cpar2, pub.ki2, pub.ir2, pub.index2, b2)) return false;

    FiatShamirChannel channel;
    AbsorbCompPreamble(channel, binding32, pub);
    channel.AbsorbDigest(cp.trace_commitment);
    const uint32_t num_boundary = static_cast<uint32_t>(b1.size() + b2.size() + 8);
    CompCoeffs coeffs;
    SqueezeCompCoeffs(channel, num_boundary, coeffs);
    std::vector<BoundaryPoint> singles; std::vector<PairBoundary> pairs;
    AssembleCompBoundary(b1, b2, coeffs.bc, singles, pairs);

    channel.AbsorbDigest(cp.constraint_commitment);
    const Fp z = channel.SqueezeField();
    const Fp g = Fp::RootOfUnity(COMP_N);
    const Fp z_g = z * g;

    for (const auto& frame : cp.ood_trace_evals) for (const Fp& val : frame) channel.AbsorbFp(val);
    channel.AbsorbFp(cp.ood_constraint_evals[0]);

    // ---- OOD constraint composition: BOTH bands' EmitConstraints (independent coefficient
    //      blocks) + single-column boundaries + the composite paired-column boundary. ----
    std::vector<Fp> ctrlL_at_z(NUM_CTRL), ctrlR_at_z(NUM_CTRL);
    for (uint32_t c = 0; c < NUM_CTRL; ++c) {
        std::vector<Fp> pl = c1[c]; stark::INTT(pl, g); ctrlL_at_z[c] = stark::EvaluatePolynomial(pl, z);
        std::vector<Fp> pr = c2[c]; stark::INTT(pr, g); ctrlR_at_z[c] = stark::EvaluatePolynomial(pr, z);
    }
    {
        const uint32_t NT = NumTransitionConstraints();
        RowView vL{cp.ood_trace_evals[0].data(), cp.ood_trace_evals[1].data(), ctrlL_at_z.data()};
        CompositionVisitor compL{coeffs.tc.data()};
        EmitConstraints(vL, compL);
        RowView vR{cp.ood_trace_evals[0].data() + CKD_NUM_COLUMNS,
                   cp.ood_trace_evals[1].data() + CKD_NUM_COLUMNS, ctrlR_at_z.data()};
        CompositionVisitor compR{coeffs.tc.data() + NT};
        EmitConstraints(vR, compR);
        const Fp zh = z.Pow(COMP_N) - Fp::One();
        if (zh.IsZero()) return false;
        Fp expected = (compL.acc + compR.acc) * zh.Inv();
        for (const BoundaryPoint& bp : singles) {
            const Fp denom = z - g.Pow(bp.row);
            if (denom.IsZero()) return false;
            expected = expected + bp.coeff * (cp.ood_trace_evals[0][bp.col] - bp.expected) * denom.Inv();
        }
        for (const PairBoundary& pp : pairs) {
            const Fp denom = z - g.Pow(pp.row);
            if (denom.IsZero()) return false;
            expected = expected + pp.coeff * (cp.ood_trace_evals[0][pp.col_a] - cp.ood_trace_evals[0][pp.col_b]) * denom.Inv();
        }
        if (expected != cp.ood_constraint_evals[0]) return false;
    }

    std::vector<Fp> alphas, betas, gammas;
    alphas.reserve(cp.num_columns); betas.reserve(cp.num_columns);
    for (uint32_t i = 0; i < cp.num_columns; ++i) alphas.push_back(channel.SqueezeField());
    for (uint32_t i = 0; i < cp.num_columns; ++i) betas.push_back(channel.SqueezeField());
    gammas.push_back(channel.SqueezeField());

    std::vector<Fp> fri_alphas;
    fri_alphas.reserve(cp.fri_layers);
    for (uint32_t i = 0; i < cp.fri_layers; ++i) { channel.AbsorbDigest(cp.fri_commitments[i]); fri_alphas.push_back(channel.SqueezeField()); }
    for (const Fp& coeff : cp.fri_final_coeffs) channel.AbsorbFp(coeff);

    if (channel.GrindingZeroBits(cp.grinding_nonce) < CKD_GRINDING_BITS) return false;
    channel.AbsorbGrindingNonce(cp.grinding_nonce);

    const uint64_t lde_domain_size = static_cast<uint64_t>(COMP_N) * cp.blowup_factor;
    const Fp g_lde = Fp::RootOfUnity(lde_domain_size);
    const Fp coset_shift = Fp::FromRaw(stark::COSET_SHIFT);
    if (lde_domain_size <= cp.num_queries) return false;
    std::vector<uint64_t> query_indices;
    query_indices.reserve(cp.num_queries);
    while (query_indices.size() < cp.num_queries) {
        const uint64_t idx = channel.SqueezeIndex(lde_domain_size);
        bool dup = false;
        for (uint64_t prev : query_indices) if (prev == idx) { dup = true; break; }
        if (!dup) query_indices.push_back(idx);
    }

    std::vector<Fp> deep_values;
    deep_values.reserve(cp.num_queries);
    for (uint32_t q = 0; q < cp.num_queries; ++q) {
        const QueryProof& qp = cp.queries[q];
        const uint64_t idx = query_indices[q];
        if (qp.trace_values.size() != cp.num_columns) return false;
        const auto trace_leaf = PoseidonHash(qp.trace_values.data(), qp.trace_values.size());
        if (!VerifyMerklePathLocal(cp.trace_commitment, idx, trace_leaf, qp.trace_path)) return false;
        const auto constraint_leaf = PoseidonHash(&qp.constraint_value, 1);
        if (!VerifyMerklePathLocal(cp.constraint_commitment, idx, constraint_leaf, qp.constraint_path)) return false;
        const Fp x = coset_shift * g_lde.Pow(idx);
        Fp deep_val;
        if (!ComputeDeepValueLocal(qp.trace_values, qp.constraint_value, cp.ood_trace_evals,
                                   cp.ood_constraint_evals, x, z, z_g, alphas, betas, gammas, deep_val))
            return false;
        deep_values.push_back(deep_val);
    }
    return VerifyFRILocal(cp, fri_alphas, query_indices, deep_values, lde_domain_size, coset_shift);
}

bool CompOodQueryPoints_TESTONLY(std::span<const unsigned char> proof_bytes,
                                 std::span<const unsigned char> binding32, CompOodQueryPoints& out)
{
    if (binding32.size() != 32) return false;
    CkdStarkProof cp;
    CompPublic pub;
    if (!DeserializeCompositeProof(proof_bytes, cp, pub)) return false;
    if (cp.ood_trace_evals.size() != 2) return false;
    if (cp.queries.size() != cp.num_queries) return false;

    // Rebuild the public controls + boundary set from the journal (EXACTLY as the
    // verifier does) so the Fiat-Shamir replay matches byte-for-byte.
    Seg2Plan p1, p2;
    if (!BuildSeg2hPlan(pub.index1, p1) || !BuildSeg2hPlan(pub.index2, p2)) return false;
    TraceCols c1, c2;
    BuildSeg2hControls(p1, c1);
    BuildSeg2hControls(p2, c2);
    std::vector<BoundaryPoint> b1, b2;
    if (!RebuildBandBoundary(pub.kpar1, pub.cpar1, pub.ki1, pub.ir1, pub.index1, b1)) return false;
    if (!RebuildBandBoundary(pub.kpar2, pub.cpar2, pub.ki2, pub.ir2, pub.index2, b2)) return false;

    FiatShamirChannel channel;
    AbsorbCompPreamble(channel, binding32, pub);
    channel.AbsorbDigest(cp.trace_commitment);
    const uint32_t num_boundary = static_cast<uint32_t>(b1.size() + b2.size() + 8);
    CompCoeffs coeffs;
    SqueezeCompCoeffs(channel, num_boundary, coeffs);
    channel.AbsorbDigest(cp.constraint_commitment);
    const Fp z = channel.SqueezeField();
    const Fp g = Fp::RootOfUnity(COMP_N);
    out.z = z;
    out.z_g = z * g;
    for (const auto& frame : cp.ood_trace_evals) for (const Fp& val : frame) channel.AbsorbFp(val);
    channel.AbsorbFp(cp.ood_constraint_evals[0]);
    for (uint32_t i = 0; i < cp.num_columns; ++i) (void)channel.SqueezeField(); // alphas
    for (uint32_t i = 0; i < cp.num_columns; ++i) (void)channel.SqueezeField(); // betas
    (void)channel.SqueezeField();                                              // gamma
    for (uint32_t i = 0; i < cp.fri_layers; ++i) { channel.AbsorbDigest(cp.fri_commitments[i]); (void)channel.SqueezeField(); }
    for (const Fp& coeff : cp.fri_final_coeffs) channel.AbsorbFp(coeff);
    if (channel.GrindingZeroBits(cp.grinding_nonce) < CKD_GRINDING_BITS) return false;
    channel.AbsorbGrindingNonce(cp.grinding_nonce);

    const uint64_t lde = static_cast<uint64_t>(COMP_N) * cp.blowup_factor;
    const Fp g_lde = Fp::RootOfUnity(lde);
    const Fp coset_shift = Fp::FromRaw(stark::COSET_SHIFT);
    std::vector<uint64_t> qidx;
    qidx.reserve(cp.num_queries);
    while (qidx.size() < cp.num_queries) {
        const uint64_t idx = channel.SqueezeIndex(lde);
        bool dup = false;
        for (uint64_t p : qidx) if (p == idx) { dup = true; break; }
        if (!dup) qidx.push_back(idx);
    }

    out.ood0 = cp.ood_trace_evals[0];
    out.ood1 = cp.ood_trace_evals[1];
    out.query_x.clear();
    out.query_vals.clear();
    out.query_x.reserve(qidx.size());
    out.query_vals.reserve(qidx.size());
    for (size_t q = 0; q < qidx.size(); ++q) {
        out.query_x.push_back(coset_shift * g_lde.Pow(qidx[q]));
        out.query_vals.push_back(cp.queries[q].trace_values);
    }
    return true;
}

// ===========================================================================
// The FULL 5-STEP DERIVATION-CHAIN COMPOSITE STARK.
// Folds band0 (the hardened master circuit, native 1024 rows) + bands 1..4 (seg-2H / seg-2, 512
// rows zero-padded to 1024, COL_KPAR held through padding) SIDE-BY-SIDE into ONE
// committed composite trace (W_CHAIN = 5*CKD_NUM_COLUMNS columns x N_CHAIN=1024
// rows) and expresses the four 5-step native composite boundary register-equalities as AIR
// PAIRED-COLUMN BOUNDARY CONSTRAINTS. PURE COMPOSITION: each band reuses its own
// EmitConstraints VERBATIM (5 independent FS coefficient blocks); the boundaries
// are NEW composition-layer constraints over already-exposed columns. Trace
// blinding (generalized to N=1024) masks every committed column. The FRI
// randomizer is added in the prover below; no leaf/address strip. See ckd_air.h.
// ===========================================================================
namespace {

constexpr uint32_t CHAIN_BANDS = 5;
constexpr uint32_t W_CHAIN = CHAIN_BANDS * CKD_NUM_COLUMNS;    // 7205 (folded width)
constexpr uint32_t N_CHAIN = CKD_TRACE_LENGTH;                 // 1024 (master native length)
constexpr uint32_t NUM_CTRL_CHAIN = CHAIN_BANDS * NUM_CTRL;    // 200
constexpr uint8_t CHAIN_PROOF_MAGIC[4] = {'S', 'T', 'K', '5'};// STK-5step-chain
constexpr uint8_t CHAIN_PROOF_VERSION = 0x02;                 // v2: carries per-query FRI randomizer R(x)
constexpr char CHAIN_TRANSCRIPT_TAG[] = "QSAVE/v1/ckd-air-m2c1a-composite-5step-chain-transcript";
constexpr char CHAIN_BLIND_TAG[] = "QSAVE/v1/mono-chain5-blind/v1";
constexpr char CHAIN_FRI_RAND_TAG[] = "QSAVE/v1/mono-chain5-frirand/v1";
constexpr uint32_t CHAIN_FRI_DEG_BOUND = stark::MAX_CONSTRAINT_DEGREE * N_CHAIN; // 8192

static_assert(W_CHAIN == 7205, "5 bands x 1441 columns");
static_assert(N_CHAIN == 1024, "chain composite length == master native length");
// Dominant masked DEEP-composition term is the base-4 crumb booleanity (total
// degree 4) on a masked column of degree N_CHAIN+B: deg(Q) = 3*N_CHAIN + 4*B,
// which must stay under MAX_CONSTRAINT_DEGREE*N_CHAIN (3328 < 8192, wide margin).
static_assert(3u * N_CHAIN + 4u * CKD_BLIND_DEGREE < stark::MAX_CONSTRAINT_DEGREE * N_CHAIN,
              "chain mask degree within FRI bound");

//! Chain-composite public journal. band0 (master) = (seed_len, index0, il0=child k_i,
//! ir0=child I_R'); bands 1..4 (seg) = (index, kpar, cpar, ki, ir). Self-contained in
//! the proof; the verifier rebuilds each band's boundary + controls + the transcript
//! from it (master via BuildPublicPlan/BuildBoundary; seg via BuildSeg2*).
struct CompChainPublic {
    uint16_t seed_len{0};
    uint32_t index0{0};
    std::array<unsigned char, 32> il0{}, ir0{};
    uint32_t sidx[4]{};
    std::array<unsigned char, 32> kpar[4], cpar[4], ki[4], ir[4];
};

//! The 4 chain boundaries: each an 8-lane SAME-ROW paired-column equality
//! child_band.COL_C2_KI == parent_band.COL_KPAR at `row`. b0 sits at ROW_CHILD=976
//! (relying on band1's COL_KPAR held through padding); b1..b3 at S2_ROW_CHILD=464.
struct ChainBoundarySpec { uint32_t child_band; uint32_t parent_band; uint32_t row; };
constexpr ChainBoundarySpec kChainBoundaries[4] = {
    {0, 1, ROW_CHILD},     // b0: master child (976) == step1 parent, CONSTRAINED-held @976
                           //     (ChainPadSegCtrl extends selRegHold over band1's padding so
                           //     KPAR@976 == KPAR@511 == the real parent — see the b0-SOUNDNESS
                           //     note there; without it KPAR@976 would be a free/forgeable cell)
    {1, 2, S2_ROW_CHILD},  // b1: step1 child (464) == step2 parent (464, both real rows)
    {2, 3, S2_ROW_CHILD},  // b2: step2 child (464) == step3 parent (464, both real rows)
    {3, 4, S2_ROW_CHILD},  // b3: step3 child (464) == step4 parent (464, both real rows)
};

//! The 32 composite boundary equality points (4 boundaries x 8 lanes), SAME word/HB
//! high-low lane mapping as BoundaryRegEqualAtRows: child lane 2w == parent KPAR(w,1)
//! high half; child lane 2w+1 == parent KPAR(w,0) low half. Reuses the 2-step composite STARK
//! PairBoundary struct (single row: b0 both sides at 976, b1..3 both sides at 464).
std::vector<PairBoundary> BuildChainCompositePairs(const std::vector<Fp>& bc, size_t base)
{
    std::vector<PairBoundary> out;
    size_t k = base;
    for (const auto& s : kChainBoundaries) {
        const uint32_t ca = s.child_band * CKD_NUM_COLUMNS + COL_C2_KI;
        const uint32_t cb = s.parent_band * CKD_NUM_COLUMNS + COL_KPAR;
        for (uint32_t w = 0; w < 4; ++w) {
            out.push_back({s.row, ca + 2 * w,     cb + w * HB + 1, bc[k++]});
            out.push_back({s.row, ca + 2 * w + 1, cb + w * HB + 0, bc[k++]});
        }
    }
    return out;
}

//! Pad a seg band's 512-row committed TRACE to N_CHAIN=1024 rows in place. b0 SOUNDNESS:
//! the b0 boundary reads band1's COL_KPAR at row 976 (a padding row), so KPAR there must be
//! CONSTRAINED to the real parent, not a free cell. We CONTINUE both held-constant registers
//! COL_KPAR AND COL_CPAR (rows 512..1023 = the value at row 511) and (in ChainPadSegCtrl)
//! extend the CT_SELREGHOLD hold over the padding — the hold then binds KPAR@976 == KPAR@511
//! == the real parent. CPAR must be continued too because CT_SELREGHOLD gates the CPAR-hold
//! as well (selRegHold=1 with CPAR zero-padded would violate the CPAR-hold = broken
//! completeness). Every OTHER column zero-pads (no seg constraint reads those on padding rows).
void ChainPadSegTrace(TraceCols& trace)
{
    for (uint32_t c = 0; c < CKD_NUM_COLUMNS; ++c) {
        const bool is_held = (c >= COL_KPAR && c < COL_KPAR + 8) ||
                             (c >= COL_CPAR && c < COL_CPAR + 8); // KPAR/CPAR constant on [0,511]
        const Fp hold = is_held ? trace[c][S2_N - 1] : Fp::Zero();
        trace[c].resize(N_CHAIN, Fp::Zero());
        if (is_held) for (uint32_t r = S2_N; r < N_CHAIN; ++r) trace[c][r] = hold;
    }
}

//! Pad a seg band's 512-row CONTROL columns to 1024 rows. b0 SOUNDNESS: extend the
//! KPAR/CPAR forward-hold (CT_SELREGHOLD, read ONLY at the KPAR/CPAR hold constraint —
//! ckd_air.cpp:1325-1326 — nothing else reads it) across the padding so KPAR@976 is
//! CONSTRAINED == the real parent. selRegHold@r ties reg@(r+1)==reg@r; the seg's own
//! controls hold to r<=S2_N-2 (510), so set r in [S2_N-1, N_CHAIN-2] to chain 511->1023
//! (row N_CHAIN-1 left off, so no 1023->0 wrap constraint). Every OTHER selector stays zero
//! (all other transition constraints gated off on padding — the constrained-idle padding fact).
void ChainPadSegCtrl(TraceCols& ctrl)
{
    for (uint32_t c = 0; c < NUM_CTRL; ++c) ctrl[c].resize(N_CHAIN, Fp::Zero());
    for (uint32_t r = S2_N - 1; r <= N_CHAIN - 2; ++r) ctrl[CT_SELREGHOLD][r] = Fp::One();
}

//! Derive a per-proof domain-separated chain key from the FULL public statement AND the
//! SECRET keying material LAST. CSHA512 over: tag || binding || LE32(N_CHAIN) ||
//! LE32(W_CHAIN) || LE32(index0..4) || then the secrets (master k_par/c_par = il/ir,
//! then bands 1..4 committed k_par/c_par). Deterministic PRF; hiding is computational
//! under CSHA512. Trace blinding (CHAIN_BLIND_TAG) and FRI randomizer (CHAIN_FRI_RAND_TAG)
//! use distinct domain tags so their streams are cryptographically independent.
void ChainDeriveKey(const char* tag, size_t tag_len,
                    std::span<const unsigned char> binding32,
                    const uint32_t idx[5],
                    const std::array<unsigned char, 32> kpar[5],
                    const std::array<unsigned char, 32> cpar[5],
                    unsigned char out64[64])
{
    CSHA512 h;
    h.Write(reinterpret_cast<const unsigned char*>(tag), tag_len);
    h.Write(binding32.data(), binding32.size());
    auto wr32 = [&](uint32_t v) {
        const unsigned char b[4] = {static_cast<unsigned char>(v & 0xFF), static_cast<unsigned char>((v >> 8) & 0xFF),
                                    static_cast<unsigned char>((v >> 16) & 0xFF), static_cast<unsigned char>((v >> 24) & 0xFF)};
        h.Write(b, 4);
    };
    wr32(N_CHAIN);
    wr32(W_CHAIN);
    for (int b = 0; b < 5; ++b) wr32(idx[b]);
    for (int b = 0; b < 5; ++b) { // secret keying material LAST
        h.Write(kpar[b].data(), 32);
        h.Write(cpar[b].data(), 32);
    }
    h.Finalize(out64);
}

//! Generate the FRI randomizer polynomial R(X) of degree < CHAIN_FRI_DEG_BOUND (8192)
//! via HMAC-SHA512 counter mode under `rand_key` (derived with CHAIN_FRI_RAND_TAG,
//! independent of trace blind_key). All 8192 coefficients are independent uniform Fp
//! elements, acting as a one-time pad over F_p[X]_{<8192} when added as delta*R(X) to
//! the DEEP polynomial f_0(X).
void ChainGenerateFriRandomizer(const unsigned char rand_key[64], std::vector<Fp>& coeffs)
{
    coeffs.resize(CHAIN_FRI_DEG_BOUND);
    uint32_t produced = 0, counter = 0;
    while (produced < CHAIN_FRI_DEG_BOUND) {
        const unsigned char msg[4] = {static_cast<unsigned char>(counter & 0xFF),
                                      static_cast<unsigned char>((counter >> 8) & 0xFF),
                                      static_cast<unsigned char>((counter >> 16) & 0xFF),
                                      static_cast<unsigned char>((counter >> 24) & 0xFF)};
        unsigned char blk[CHMAC_SHA512::OUTPUT_SIZE];
        CHMAC_SHA512(rand_key, 64).Write(msg, sizeof(msg)).Finalize(blk);
        for (int k = 0; k < 8 && produced < CHAIN_FRI_DEG_BOUND; ++k) {
            uint64_t v = 0;
            for (int b = 7; b >= 0; --b) v = (v << 8) | blk[8 * k + b];
            coeffs[produced++] = Fp(v);
        }
        memory_cleanse(blk, sizeof(blk));
        ++counter;
    }
}

//! Mask a committed chain column's coefficient vector in place (after INTT, before
//! LDE): M_c = P_c + r_c(x)*(x^N_CHAIN - 1), r_c an independent per-column HMAC-SHA512
//! PRF stream. Verbatim CompBlindColumn body with N fixed to N_CHAIN=1024.
void ChainBlindColumn(std::vector<Fp>& coeffs, const unsigned char blind_key[64], uint32_t col)
{
    const uint32_t N = N_CHAIN;
    const uint32_t B = CKD_BLIND_DEGREE;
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

//! Absorb the chain composite public preamble (domain-separated tag, binding, shape,
//! all 5 indices, and EVERY public journal scalar) — binds every challenge to the full
//! composite statement, the STK discipline.
void AbsorbChainPreamble(FiatShamirChannel& ch, std::span<const unsigned char> binding32,
                         const CompChainPublic& pub)
{
    ch.Absorb(reinterpret_cast<const unsigned char*>(CHAIN_TRANSCRIPT_TAG),
              sizeof(CHAIN_TRANSCRIPT_TAG) - 1);
    ch.Absorb(binding32.data(), binding32.size());
    auto abs32 = [&](uint32_t v) {
        const unsigned char b[4] = {static_cast<unsigned char>(v & 0xFF), static_cast<unsigned char>((v >> 8) & 0xFF),
                                    static_cast<unsigned char>((v >> 16) & 0xFF), static_cast<unsigned char>((v >> 24) & 0xFF)};
        ch.Absorb(b, 4);
    };
    abs32(N_CHAIN);
    abs32(W_CHAIN);
    { const unsigned char sl[2] = {static_cast<unsigned char>(pub.seed_len & 0xFF),
                                   static_cast<unsigned char>((pub.seed_len >> 8) & 0xFF)}; ch.Absorb(sl, 2); }
    abs32(pub.index0);
    ch.Absorb(pub.il0.data(), 32);
    ch.Absorb(pub.ir0.data(), 32);
    for (int b = 0; b < 4; ++b) {
        abs32(pub.sidx[b]);
        ch.Absorb(pub.kpar[b].data(), 32);
        ch.Absorb(pub.cpar[b].data(), 32);
        ch.Absorb(pub.ki[b].data(), 32);
        ch.Absorb(pub.ir[b].data(), 32);
    }
}

//! Squeeze the chain composite coefficients: 5 x NumTransitionConstraints() transition
//! coefficients (an INDEPENDENT block per band) + num_boundary boundary coefficients.
struct ChainCoeffs { std::vector<Fp> tc; std::vector<Fp> bc; };
void SqueezeChainCoeffs(FiatShamirChannel& ch, uint32_t num_boundary, ChainCoeffs& c)
{
    c.tc.resize(static_cast<size_t>(CHAIN_BANDS) * NumTransitionConstraints());
    for (auto& v : c.tc) v = ch.SqueezeField();
    c.bc.resize(num_boundary);
    for (auto& v : c.bc) v = ch.SqueezeField();
}

//! Assemble the composite single-column boundary list (band0 as-is, bands 1..4 offset by
//! band*CKD_NUM_COLUMNS) with FS coefficients, and the 32 composite pair points. `bnds`
//! are the 5 bands' single-column boundary sets. Order is FIXED (prover == verifier).
void AssembleChainBoundary(const std::vector<BoundaryPoint> bnds[CHAIN_BANDS], const std::vector<Fp>& bc,
                           std::vector<BoundaryPoint>& singles, std::vector<PairBoundary>& pairs)
{
    singles.clear();
    size_t total = 0;
    for (uint32_t b = 0; b < CHAIN_BANDS; ++b) total += bnds[b].size();
    singles.reserve(total);
    size_t k = 0;
    for (uint32_t b = 0; b < CHAIN_BANDS; ++b)
        for (const auto& bp : bnds[b]) singles.push_back({bp.row, bp.col + b * CKD_NUM_COLUMNS, bp.expected, bc[k++]});
    pairs = BuildChainCompositePairs(bc, k); // consumes the final 32 coefficients
}

//! Rebuild band0 (master) controls + single-column boundary from the PUBLIC journal
//! (the SAME BuildControls/BuildBoundary the prover used, from seed_len/index0/il0/ir0).
bool RebuildMasterBand(const CompChainPublic& pub, TraceCols& ctrl, std::vector<BoundaryPoint>& bnd)
{
    PublicPlan plan;
    if (!BuildPublicPlan(pub.seed_len, pub.index0, plan)) return false;
    BuildControls(plan, ctrl);
    const uint32_t nb = NumBoundary(plan);
    std::vector<Fp> zeros(nb, Fp::Zero());
    bnd = BuildBoundary(plan, std::span<const unsigned char>(pub.il0.data(), 32),
                        std::span<const unsigned char>(pub.ir0.data(), 32), zeros);
    return true;
}

//! Rebuild a seg band (1..4) controls (ZERO-PADDED to 1024, matching the prover) + its
//! single-column boundary from the PUBLIC journal. Hardened bands (1,2) use BuildSeg2h*;
//! non-hardened bands (3,4) reconstruct serP(k_par*G) for the fully-public data block.
bool RebuildSegBand(const std::array<unsigned char, 32>& kpar, const std::array<unsigned char, 32>& cpar,
                    const std::array<unsigned char, 32>& ki, const std::array<unsigned char, 32>& irp,
                    uint32_t index, bool hardened, TraceCols& ctrl, std::vector<BoundaryPoint>& bnd)
{
    Seg2Plan p;
    if (hardened) {
        if (!BuildSeg2hPlan(index, p)) return false;
        BuildSeg2hControls(p, ctrl);
    } else {
        unsigned char serp[33];
        eccomplete::AffinePoint P;
        if (!eccomplete::ScalarMulG(std::span<const unsigned char>(kpar.data(), 32), P)) return false;
        const auto s = eccomplete::SerpCompressed(P);
        std::memcpy(serp, s.data(), 33);
        if (!BuildSeg2Plan(index, serp, p)) return false;
        BuildSeg2Controls(p, ctrl);
    }
    ChainPadSegCtrl(ctrl); // pad 512 -> 1024 (all-zero controls), matching the prover
    Seg2Witness w;
    std::memcpy(w.kpar, kpar.data(), 32);
    std::memcpy(w.cpar, cpar.data(), 32);
    std::memcpy(w.ki, ki.data(), 32);
    std::memcpy(w.irp, irp.data(), 32);
    bnd = BuildSeg2Boundary(p, w);
    return true;
}

} // namespace

MonoComposite5StepChainStark MonoComposite5StepChainStarkProve_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32, uint32_t index0,
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2,
    std::span<const unsigned char> k_par3_32, std::span<const unsigned char> c_par3_32, uint32_t index3,
    std::span<const unsigned char> k_par4_32, std::span<const unsigned char> c_par4_32, uint32_t index4,
    int splice_boundary,
    std::span<const unsigned char> wrong_par_32,
    std::span<const unsigned char> wrong_chain_32,
    bool blind,
    std::vector<uint32_t>* blinded_cols_out,
    int tamper_band, uint32_t tamper_row, uint32_t tamper_col, uint64_t tamper_delta,
    bool tamper_rand_degree)
{
    MonoComposite5StepChainStark out{};
    out.rows = N_CHAIN;
    out.columns = W_CHAIN;
    if (binding32.size() != 32) return out;
    if (k_par1_32.size() != 32 || c_par1_32.size() != 32 || k_par2_32.size() != 32 || c_par2_32.size() != 32 ||
        k_par3_32.size() != 32 || c_par3_32.size() != 32 || k_par4_32.size() != 32 || c_par4_32.size() != 32) return out;
    // Dispatch guards: step0/1/2 hardened (>= 2^31); step3/4 non-hardened (< 2^31).
    if ((index0 & 0x80000000u) == 0 || (index1 & 0x80000000u) == 0 || (index2 & 0x80000000u) == 0) return out;
    if ((index3 & 0x80000000u) != 0 || (index4 & 0x80000000u) != 0) return out;

    const bool splice = (splice_boundary >= 0 && splice_boundary <= 3);
    if (splice && (wrong_par_32.size() != 32 || wrong_chain_32.size() != 32)) return out;
    const int splice_band = splice ? splice_boundary + 1 : -1; // the parent-side step that is decoupled

    // Per-band seg inputs (bands 1..4). band `b` uses (bkp[b-1], bcc[b-1], bidx[b-1]).
    std::span<const unsigned char> bkp[4] = {k_par1_32, k_par2_32, k_par3_32, k_par4_32};
    std::span<const unsigned char> bcc[4] = {c_par1_32, c_par2_32, c_par3_32, c_par4_32};
    const uint32_t bidx[4] = {index1, index2, index3, index4};
    const bool bhard[4] = {true, true, false, false};

    // ---- Build band0 (the hardened master circuit seed-anchored master), native 1024 rows. ----
    PublicPlan plan0;
    if (!BuildPublicPlan(static_cast<uint32_t>(wallet_seed.size()), index0, plan0)) return out;
    WitnessPlan wp0;
    if (!BuildWitnessPlan(wallet_seed, plan0, wp0, index0)) return out;
    TraceCols t0, ctrl0;
    if (!BuildTrace(wp0, t0, nullptr, nullptr)) return out;
    BuildControls(plan0, ctrl0);
    const uint32_t nb0 = NumBoundary(plan0);
    std::vector<Fp> zeros0(nb0, Fp::Zero());
    std::vector<BoundaryPoint> bnd0 = BuildBoundary(plan0, std::span<const unsigned char>(wp0.ki, 32),
                                                    std::span<const unsigned char>(wp0.irp, 32), zeros0);
    const bool t0_ok = CheckTrace(t0, ctrl0, bnd0);

    // ---- Build bands 1..4 (seg-2H hardened / seg-2 non-hardened), 512 rows. ----
    TraceCols tb[4], cb[4];
    std::vector<BoundaryPoint> bndb[4];
    std::array<unsigned char, 32> seg_kpar[4], seg_cpar[4], seg_ki[4], seg_irp[4];
    bool tb_ok[4] = {false, false, false, false};
    bool built_all = true;
    for (int b = 0; b < 4; ++b) {
        const bool this_spliced = (splice_band == b + 1);
        std::span<const unsigned char> kp = this_spliced ? wrong_par_32 : bkp[b];
        std::span<const unsigned char> cc = this_spliced ? wrong_chain_32 : bcc[b];
        Seg2Plan pl; Seg2Witness wt;
        const bool ok = bhard[b] ? BuildSeg2hFull(kp, cc, bidx[b], pl, wt, cb[b], tb[b], bndb[b])
                                 : BuildSeg2Full(kp, cc, bidx[b], pl, wt, cb[b], tb[b], bndb[b]);
        if (!ok) { built_all = false; break; }
        std::memcpy(seg_kpar[b].data(), kp.data(), 32);
        std::memcpy(seg_cpar[b].data(), cc.data(), 32);
        std::memcpy(seg_ki[b].data(), wt.ki, 32);
        std::memcpy(seg_irp[b].data(), wt.irp, 32);
        tb_ok[b] = CheckSeg2Trace(tb[b], cb[b], bndb[b]);
    }
    auto cleanse_bands = [&]() {
        for (auto& col : t0) memory_cleanse(col.data(), col.size() * sizeof(Fp));
        for (int b = 0; b < 4; ++b) for (auto& col : tb[b]) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    };
    if (!built_all) { cleanse_bands(); return out; }

    // ---- Honest self-check: all 5 bands native-valid + all 4 boundary register-equalities
    //      on the UNPADDED traces (native rows: b0 master@976 vs seg@464; b1..3 seg@464). A
    //      splice keeps all sub-traces valid but its target boundary equality is FALSE. ----
    const bool all_trace_ok = t0_ok && tb_ok[0] && tb_ok[1] && tb_ok[2] && tb_ok[3];
    const bool b0 = BoundaryRegEqualAtRows(t0, ROW_CHILD, tb[0], S2_ROW_CHILD);
    const bool b1 = BoundaryRegEqualAtRows(tb[0], S2_ROW_CHILD, tb[1], S2_ROW_CHILD);
    const bool b2 = BoundaryRegEqualAtRows(tb[1], S2_ROW_CHILD, tb[2], S2_ROW_CHILD);
    const bool b3 = BoundaryRegEqualAtRows(tb[2], S2_ROW_CHILD, tb[3], S2_ROW_CHILD);
    out.honest_self_check = all_trace_ok && b0 && b1 && b2 && b3;
    if (!all_trace_ok) { cleanse_bands(); return out; } // every band must be individually valid always
    if (!splice && !out.honest_self_check) { cleanse_bands(); return out; } // honest build requires all boundaries

    // MEASUREMENT-ONLY: the four shared boundary keys + the wallet leaf.
    out.boundary_key_b0 = seg_kpar[0]; // step1 parent == priv(m/84')
    out.boundary_key_b1 = seg_kpar[1]; // step2 parent == priv(m/84'/0')
    out.boundary_key_b2 = seg_kpar[2]; // step3 parent == priv(m/84'/0'/0')
    out.boundary_key_b3 = seg_kpar[3]; // step4 parent == priv(m/84'/0'/0'/0)
    out.leaf_priv = seg_ki[3];         // band4 child k_i == priv(m/84'/0'/0'/0/0)

    // ---- Public journal reflects the COMMITTED trace (splice: the decoupled band's
    //      scalars are the committed ones). ----
    CompChainPublic pub;
    pub.seed_len = static_cast<uint16_t>(wallet_seed.size());
    pub.index0 = index0;
    std::memcpy(pub.il0.data(), wp0.ki, 32);
    std::memcpy(pub.ir0.data(), wp0.irp, 32);
    for (int b = 0; b < 4; ++b) {
        pub.sidx[b] = bidx[b];
        pub.kpar[b] = seg_kpar[b];
        pub.cpar[b] = seg_cpar[b];
        pub.ki[b] = seg_ki[b];
        pub.ir[b] = seg_irp[b];
    }

    // ---- Fold: composite trace = [ band0 (1024) | band1..4 (512 -> pad 1024) ]. ----
    ChainPadSegTrace(tb[0]); ChainPadSegTrace(tb[1]); ChainPadSegTrace(tb[2]); ChainPadSegTrace(tb[3]);
    ChainPadSegCtrl(cb[0]); ChainPadSegCtrl(cb[1]); ChainPadSegCtrl(cb[2]); ChainPadSegCtrl(cb[3]);
    TraceCols trace(W_CHAIN);
    for (uint32_t c = 0; c < CKD_NUM_COLUMNS; ++c) trace[c] = std::move(t0[c]);
    for (int b = 0; b < 4; ++b)
        for (uint32_t c = 0; c < CKD_NUM_COLUMNS; ++c)
            trace[(b + 1) * CKD_NUM_COLUMNS + c] = std::move(tb[b][c]);
    TraceCols ctrl(NUM_CTRL_CHAIN);
    for (uint32_t c = 0; c < NUM_CTRL; ++c) ctrl[c] = std::move(ctrl0[c]);
    for (int b = 0; b < 4; ++b)
        for (uint32_t c = 0; c < NUM_CTRL; ++c)
            ctrl[(b + 1) * NUM_CTRL + c] = std::move(cb[b][c]);

    // ---- TEST-ONLY padding tamper: perturb a folded composite cell after the (unpadded)
    //      self-check, before commit. A booleanity/crumb padding cell -> verify REJECTS; a
    //      non-constrained padding cell is INERT (verify still passes). ----
    if (tamper_band >= 0 && tamper_band < static_cast<int>(CHAIN_BANDS) &&
        tamper_col < CKD_NUM_COLUMNS && tamper_row < N_CHAIN) {
        const uint32_t tc = static_cast<uint32_t>(tamper_band) * CKD_NUM_COLUMNS + tamper_col;
        trace[tc][tamper_row] = trace[tc][tamper_row] + Fp(tamper_delta);
    }

    auto cleanse_trace = [&trace]() { for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp)); };

    const uint32_t FRI_LAYERS = CanonicalFriLayers(N_CHAIN);
    const uint64_t LDE = static_cast<uint64_t>(N_CHAIN) * CKD_BLOWUP_FACTOR;
    const Fp omega_trace = Fp::RootOfUnity(N_CHAIN);
    const Fp coset_shift = Fp(Fp::GENERATOR);

    // ---- Trace blinding: derive the per-proof blind key from the ACTUALLY-COMMITTED band
    //      material (master k_par/c_par = wp0.il/ir; bands 1..4 committed seg_kpar/cpar). ----
    const uint32_t idx5[5] = {index0, index1, index2, index3, index4};
    std::array<unsigned char, 32> kpar5[5], cpar5[5];
    std::memcpy(kpar5[0].data(), wp0.il, 32); std::memcpy(cpar5[0].data(), wp0.ir, 32);
    for (int b = 0; b < 4; ++b) { kpar5[b + 1] = seg_kpar[b]; cpar5[b + 1] = seg_cpar[b]; }
    unsigned char blind_key[64];
    unsigned char rand_key[64];
    if (blind) {
        ChainDeriveKey(CHAIN_BLIND_TAG, sizeof(CHAIN_BLIND_TAG) - 1, binding32, idx5, kpar5, cpar5, blind_key);
        ChainDeriveKey(CHAIN_FRI_RAND_TAG, sizeof(CHAIN_FRI_RAND_TAG) - 1, binding32, idx5, kpar5, cpar5, rand_key);
    }
    std::vector<char> did_blind;
    if (blind && blinded_cols_out) did_blind.assign(W_CHAIN, 0);

    // ---- LDE of every committed column. Trace blinding masks each column AFTER INTT / BEFORE LDE;
    //      the mask vanishes on the trace domain H so every band constraint + the boundaries
    //      are unchanged. ----
    std::vector<std::vector<Fp>> trace_polys(W_CHAIN), lde(W_CHAIN);
    ParallelFor(W_CHAIN, 2, [&](uint64_t cbn, uint64_t ce) {
        for (uint64_t col = cbn; col < ce; ++col) {
            trace_polys[col] = trace[col];
            stark::INTT(trace_polys[col], omega_trace);
            if (blind) {
                ChainBlindColumn(trace_polys[col], blind_key, static_cast<uint32_t>(col));
                if (blinded_cols_out) did_blind[col] = 1;
            }
            lde[col] = stark::EvaluateOnCoset(trace_polys[col], static_cast<uint32_t>(LDE), coset_shift);
        }
    });
    if (blind) memory_cleanse(blind_key, 64);
    if (blind && blinded_cols_out) {
        blinded_cols_out->clear();
        for (uint32_t c = 0; c < W_CHAIN; ++c) if (did_blind[c]) blinded_cols_out->push_back(c);
    }
    std::vector<std::vector<Fp>> ctrl_polys(NUM_CTRL_CHAIN), ctrl_lde(NUM_CTRL_CHAIN);
    ParallelFor(NUM_CTRL_CHAIN, 2, [&](uint64_t cbn, uint64_t ce) {
        for (uint64_t col = cbn; col < ce; ++col) {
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

    // ---- Commit the composite trace (W_CHAIN-wide leaves). ----
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> trace_leaves(LDE);
    ParallelFor(LDE, 1u << 14, [&](uint64_t bg, uint64_t en) {
        std::vector<Fp> leaf(W_CHAIN);
        for (uint64_t i = bg; i < en; ++i) {
            for (uint32_t col = 0; col < W_CHAIN; ++col) leaf[col] = lde[col][i];
            trace_leaves[i] = PoseidonHash(leaf.data(), W_CHAIN);
        }
    });
    MerkleTree trace_tree = BuildMerkleParallel(trace_leaves);
    trace_leaves.clear(); trace_leaves.shrink_to_fit();

    // ---- Fiat-Shamir: preamble + trace root -> transition/boundary coefficients. ----
    FiatShamirChannel channel;
    AbsorbChainPreamble(channel, binding32, pub);
    channel.AbsorbDigest(trace_tree.Root());
    uint32_t num_singles = static_cast<uint32_t>(bnd0.size());
    for (int b = 0; b < 4; ++b) num_singles += static_cast<uint32_t>(bndb[b].size());
    const uint32_t num_boundary = num_singles + 32;
    ChainCoeffs coeffs;
    SqueezeChainCoeffs(channel, num_boundary, coeffs);
    std::vector<BoundaryPoint> band_bnds[CHAIN_BANDS] = {bnd0, bndb[0], bndb[1], bndb[2], bndb[3]};
    std::vector<BoundaryPoint> singles; std::vector<PairBoundary> pairs;
    AssembleChainBoundary(band_bnds, coeffs.bc, singles, pairs);
    const uint32_t NT = NumTransitionConstraints();

    // ---- Constraint composition over the LDE: ALL FIVE bands' EmitConstraints
    //      (independent coefficient blocks) + the single-column boundaries + the four
    //      composite pair boundaries. ----
    const Fp omega_lde = Fp::RootOfUnity(LDE);
    std::vector<Fp> zh_inv(CKD_BLOWUP_FACTOR);
    {
        const Fp shift_n = coset_shift.Pow(N_CHAIN);
        const Fp w_n = omega_lde.Pow(N_CHAIN);
        Fp acc = shift_n;
        for (uint32_t k = 0; k < CKD_BLOWUP_FACTOR; ++k) { zh_inv[k] = acc - Fp::One(); acc = acc * w_n; }
        BatchInverse(zh_inv);
    }

    std::vector<Fp> constraint_lde(LDE, Fp::Zero());
    {
        constexpr uint64_t CHUNK = 1u << 14;
        const uint64_t num_chunks = (LDE + CHUNK - 1) / CHUNK;
        ParallelFor(num_chunks, 2, [&](uint64_t cb0, uint64_t ce0) {
            std::vector<Fp> xs(CHUNK), denom(CHUNK);
            std::vector<Fp> cur(CKD_NUM_COLUMNS), nxt(CKD_NUM_COLUMNS), ctv(NUM_CTRL);
            for (uint64_t chunk_idx = cb0; chunk_idx < ce0; ++chunk_idx) {
                const uint64_t begin = chunk_idx * CHUNK;
                const uint64_t end = std::min(LDE, begin + CHUNK);
                const uint64_t n = end - begin;
                Fp x = coset_shift * omega_lde.Pow(begin);
                for (uint64_t j = 0; j < n; ++j) { xs[j] = x; x = x * omega_lde; }
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j;
                    const uint64_t next_i = (i + CKD_BLOWUP_FACTOR) % LDE;
                    Fp acc = Fp::Zero();
                    for (uint32_t band = 0; band < CHAIN_BANDS; ++band) {
                        const uint32_t coff = band * CKD_NUM_COLUMNS;
                        const uint32_t xoff = band * NUM_CTRL;
                        for (uint32_t c = 0; c < CKD_NUM_COLUMNS; ++c) { cur[c] = lde[coff + c][i]; nxt[c] = lde[coff + c][next_i]; }
                        for (uint32_t c = 0; c < NUM_CTRL; ++c) ctv[c] = ctrl_lde[xoff + c][i];
                        RowView v{cur.data(), nxt.data(), ctv.data()};
                        CompositionVisitor comp{coeffs.tc.data() + band * NT}; // band's coefficient block
                        EmitConstraints(v, comp);                              // segment AIR, VERBATIM
                        acc = acc + comp.acc;
                    }
                    constraint_lde[i] = acc * zh_inv[i % CKD_BLOWUP_FACTOR];
                }
                for (const BoundaryPoint& bp : singles) {
                    const Fp point = omega_trace.Pow(bp.row);
                    for (uint64_t j = 0; j < n; ++j) denom[j] = xs[j] - point;
                    BatchInverse(std::span<Fp>(denom.data(), n));
                    for (uint64_t j = 0; j < n; ++j) {
                        const uint64_t i = begin + j;
                        constraint_lde[i] = constraint_lde[i] + bp.coeff * (lde[bp.col][i] - bp.expected) * denom[j];
                    }
                }
                for (const PairBoundary& pp : pairs) {   // the NEW composite-layer boundary equalities
                    const Fp point = omega_trace.Pow(pp.row);
                    for (uint64_t j = 0; j < n; ++j) denom[j] = xs[j] - point;
                    BatchInverse(std::span<Fp>(denom.data(), n));
                    for (uint64_t j = 0; j < n; ++j) {
                        const uint64_t i = begin + j;
                        constraint_lde[i] = constraint_lde[i] + pp.coeff * (lde[pp.col_a][i] - lde[pp.col_b][i]) * denom[j];
                    }
                }
            }
        });
    }

    // ---- FRI randomizer polynomial R(X) of degree < CHAIN_FRI_DEG_BOUND (8192).
    //      When blinded, R(X) has 8192 independent uniform coefficients (one-time pad over
    //      the full FRI polynomial space). When unblinded (TEST-ONLY baseline), R(X) == 0.
    //      Committed alongside constraint_lde in constraint_tree (leaf = Poseidon(Q, R)). ----
    std::vector<Fp> rand_lde;
    if (blind) {
        std::vector<Fp> rand_coeffs;
        ChainGenerateFriRandomizer(rand_key, rand_coeffs);
        memory_cleanse(rand_key, 64);
        if (tamper_rand_degree) {
            // TEST-ONLY soundness negative: inject a nonzero term at degree == CHAIN_FRI_DEG_BOUND (8192)
            // so R(X) violates the FRI degree bound (< 8192). FRI must reject.
            rand_coeffs.resize(CHAIN_FRI_DEG_BOUND + 1, Fp::Zero());
            rand_coeffs[CHAIN_FRI_DEG_BOUND] = Fp::One();
        }
        rand_lde = stark::EvaluateOnCoset(rand_coeffs, static_cast<uint32_t>(LDE), coset_shift);
        memory_cleanse(rand_coeffs.data(), rand_coeffs.size() * sizeof(Fp));
    } else {
        rand_lde.assign(LDE, Fp::Zero());
        if (tamper_rand_degree) {
            std::vector<Fp> bad(CHAIN_FRI_DEG_BOUND + 1, Fp::Zero());
            bad[CHAIN_FRI_DEG_BOUND] = Fp::One();
            rand_lde = stark::EvaluateOnCoset(bad, static_cast<uint32_t>(LDE), coset_shift);
        }
    }

    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> constraint_leaves(LDE);
    ParallelFor(LDE, 1u << 14, [&](uint64_t bg, uint64_t en) {
        for (uint64_t i = bg; i < en; ++i) {
            Fp pair[2] = {constraint_lde[i], rand_lde[i]};
            constraint_leaves[i] = PoseidonHash(pair, 2);
        }
    });
    MerkleTree constraint_tree = BuildMerkleParallel(constraint_leaves);
    constraint_leaves.clear(); constraint_leaves.shrink_to_fit();

    channel.AbsorbDigest(constraint_tree.Root());
    const Fp z = channel.SqueezeField();
    const Fp z_g = z * omega_trace;

    std::vector<std::vector<Fp>> ood_trace(2, std::vector<Fp>(W_CHAIN));
    ParallelFor(W_CHAIN, 2, [&](uint64_t cbn, uint64_t ce) {
        for (uint64_t col = cbn; col < ce; ++col) {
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
    {
        uint32_t qdeg = 0;
        for (uint64_t i = LDE; i-- > 0;) {
            if (!constraint_coeffs[i].IsZero()) { qdeg = static_cast<uint32_t>(i); break; }
        }
        out.constraint_poly_degree = qdeg;
    }
    constraint_coeffs.clear(); constraint_coeffs.shrink_to_fit();

    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < W_CHAIN; ++c) channel.AbsorbFp(ood_trace[f][c]);
    channel.AbsorbFp(ood_constraint);

    std::vector<Fp> alphas(W_CHAIN), betas(W_CHAIN);
    for (auto& v : alphas) v = channel.SqueezeField();
    for (auto& v : betas) v = channel.SqueezeField();
    const Fp gamma = channel.SqueezeField();
    const Fp delta = channel.SqueezeField();
    if (delta.IsZero()) {
        memory_cleanse(rand_lde.data(), rand_lde.size() * sizeof(Fp));
        cleanse_all();
        return out;
    }

    std::vector<Fp> deep_evals(LDE, Fp::Zero());
    {
        constexpr uint64_t CHUNK = 1u << 15;
        const uint64_t num_chunks = (LDE + CHUNK - 1) / CHUNK;
        ParallelFor(num_chunks, 2, [&](uint64_t cb0, uint64_t ce0) {
            std::vector<Fp> dz(CHUNK), dzg(CHUNK);
            for (uint64_t chunk_idx = cb0; chunk_idx < ce0; ++chunk_idx) {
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
                    for (uint32_t c = 0; c < W_CHAIN; ++c) {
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

    // ---- FRI. ----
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
        ParallelFor(half, 1u << 14, [&](uint64_t bg, uint64_t en) {
            for (uint64_t j = bg; j < en; ++j) { Fp pr[2] = {cur_evals[j], cur_evals[j + half]}; pair_leaves[j] = PoseidonHash(pr, 2); }
        });
        fri_trees.push_back(BuildMerkleParallel(pair_leaves));
        fri_roots.push_back(fri_trees.back().Root());
        channel.AbsorbDigest(fri_roots.back());
        const Fp alpha = channel.SqueezeField();
        fri_alphas.push_back(alpha);
        std::vector<Fp> next_evals(half);
        const Fp fri_shift_inv = fri_shift.Inv();
        const Fp fri_g_inv = fri_g.Inv();
        ParallelFor(half, 1u << 14, [&](uint64_t bg, uint64_t en) {
            Fp x_inv = fri_shift_inv * fri_g_inv.Pow(bg);
            for (uint64_t j = bg; j < en; ++j) {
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
    if (!stark::FinalFriPolynomialLength(static_cast<uint32_t>(cur_size), CKD_BLOWUP_FACTOR, final_poly_len)) {
        memory_cleanse(rand_lde.data(), rand_lde.size() * sizeof(Fp));
        cleanse_all();
        return out;
    }
    std::vector<Fp> fri_final = cur_evals;
    stark::INTT(fri_final, Fp::RootOfUnity(cur_size));
    for (uint32_t i = 0; i < final_poly_len; ++i) channel.AbsorbFp(fri_final[i]);

    uint64_t grinding_nonce = 0;
    while (channel.GrindingZeroBits(grinding_nonce) < CKD_GRINDING_BITS) ++grinding_nonce;
    channel.AbsorbGrindingNonce(grinding_nonce);

    std::vector<uint64_t> query_indices;
    query_indices.reserve(CKD_NUM_QUERIES);
    while (query_indices.size() < CKD_NUM_QUERIES) {
        const uint64_t idx = channel.SqueezeIndex(LDE);
        bool dup = false;
        for (uint64_t prev : query_indices) if (prev == idx) { dup = true; break; }
        if (!dup) query_indices.push_back(idx);
    }

    // ---- Serialize the self-contained composite proof. ----
    std::vector<unsigned char> proof;
    for (uint8_t b : CHAIN_PROOF_MAGIC) proof.push_back(b);
    WriteU8(proof, CHAIN_PROOF_VERSION);
    WriteU32LE(proof, N_CHAIN);
    WriteU32LE(proof, W_CHAIN);
    WriteU32LE(proof, CKD_BLOWUP_FACTOR);
    WriteU32LE(proof, CKD_NUM_QUERIES);
    WriteU32LE(proof, FRI_LAYERS);
    WriteU64LE(proof, grinding_nonce);
    WriteU16LE(proof, pub.seed_len);
    WriteU32LE(proof, pub.index0);
    proof.insert(proof.end(), pub.il0.begin(), pub.il0.end());
    proof.insert(proof.end(), pub.ir0.begin(), pub.ir0.end());
    for (int b = 0; b < 4; ++b) {
        WriteU32LE(proof, pub.sidx[b]);
        proof.insert(proof.end(), pub.kpar[b].begin(), pub.kpar[b].end());
        proof.insert(proof.end(), pub.cpar[b].begin(), pub.cpar[b].end());
        proof.insert(proof.end(), pub.ki[b].begin(), pub.ki[b].end());
        proof.insert(proof.end(), pub.ir[b].begin(), pub.ir[b].end());
    }
    WriteDigest(proof, trace_tree.Root());
    WriteDigest(proof, constraint_tree.Root());
    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < W_CHAIN; ++c) WriteFp(proof, ood_trace[f][c]);
    WriteFp(proof, ood_constraint);
    for (uint32_t i = 0; i < FRI_LAYERS; ++i) WriteDigest(proof, fri_roots[i]);
    for (uint32_t i = 0; i < final_poly_len; ++i) WriteFp(proof, fri_final[i]);
    for (uint32_t q = 0; q < CKD_NUM_QUERIES; ++q) {
        const uint64_t idx = query_indices[q];
        for (uint32_t c = 0; c < W_CHAIN; ++c) WriteFp(proof, lde[c][idx]);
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
    cleanse_all();
    out.built = true;
    out.proof_bytes = proof.size();
    out.proof = std::move(proof);
    return out;
}

namespace {

//! Deserialize a chain composite STARK proof into a CkdStarkProof (STARK fields) + the
//! chain public journal + per-query FRI randomizer openings. Fail-closed; rejects trailing bytes.
bool DeserializeChainProof(std::span<const unsigned char> data, CkdStarkProof& cp, CompChainPublic& pub,
                           std::vector<Fp>& rand_values)
{
    if (data.size() > CKD_MAX_PROOF_BYTES) return false;
    CkdProofReader reader(data);
    unsigned char magic[4];
    if (!reader.ReadBytes(magic, 4)) return false;
    if (std::memcmp(magic, CHAIN_PROOF_MAGIC, 4) != 0) return false;
    uint8_t version = 0;
    if (!reader.ReadU8(version) || version != CHAIN_PROOF_VERSION) return false;
    if (!reader.ReadU32LE(cp.trace_length)) return false;
    if (!reader.ReadU32LE(cp.num_columns)) return false;
    if (!reader.ReadU32LE(cp.blowup_factor)) return false;
    if (!reader.ReadU32LE(cp.num_queries)) return false;
    if (!reader.ReadU32LE(cp.fri_layers)) return false;
    if (!reader.ReadU64LE(cp.grinding_nonce)) return false;
    // Pinned chain composite shape.
    if (cp.trace_length != N_CHAIN || cp.num_columns != W_CHAIN ||
        cp.blowup_factor != CKD_BLOWUP_FACTOR || cp.num_queries != CKD_NUM_QUERIES ||
        cp.fri_layers != CanonicalFriLayers(N_CHAIN)) return false;
    if (!reader.ReadU16LE(pub.seed_len)) return false;
    if (pub.seed_len < CKD_MIN_SEED_LEN || pub.seed_len > CKD_MAX_SEED_LEN) return false;
    if (!reader.ReadU32LE(pub.index0)) return false;
    if ((pub.index0 & 0x80000000u) == 0) return false;
    if (!reader.ReadBytes(pub.il0.data(), 32)) return false;
    if (!reader.ReadBytes(pub.ir0.data(), 32)) return false;
    for (int b = 0; b < 4; ++b) {
        if (!reader.ReadU32LE(pub.sidx[b])) return false;
        // bands 1,2 hardened; bands 3,4 non-hardened.
        const bool hardened = (b < 2);
        if (hardened && (pub.sidx[b] & 0x80000000u) == 0) return false;
        if (!hardened && (pub.sidx[b] & 0x80000000u) != 0) return false;
        if (!reader.ReadBytes(pub.kpar[b].data(), 32)) return false;
        if (!reader.ReadBytes(pub.cpar[b].data(), 32)) return false;
        if (!reader.ReadBytes(pub.ki[b].data(), 32)) return false;
        if (!reader.ReadBytes(pub.ir[b].data(), 32)) return false;
    }

    if (!reader.ReadDigest(cp.trace_commitment)) return false;
    if (!reader.ReadDigest(cp.constraint_commitment)) return false;
    cp.ood_trace_evals.assign(2, std::vector<Fp>(cp.num_columns));
    for (int f = 0; f < 2; ++f)
        for (uint32_t c = 0; c < cp.num_columns; ++c)
            if (!reader.ReadFp(cp.ood_trace_evals[f][c])) return false;
    cp.ood_constraint_evals.assign(1, Fp::Zero());
    if (!reader.ReadFp(cp.ood_constraint_evals[0])) return false;

    cp.fri_commitments.resize(cp.fri_layers);
    for (uint32_t i = 0; i < cp.fri_layers; ++i) if (!reader.ReadDigest(cp.fri_commitments[i])) return false;

    const uint64_t lde = static_cast<uint64_t>(cp.trace_length) * cp.blowup_factor;
    uint32_t final_domain = 0;
    if (!stark::FinalFriDomainSize(static_cast<uint32_t>(lde), cp.fri_layers, final_domain)) return false;
    uint32_t final_len = 0;
    if (!stark::FinalFriPolynomialLength(final_domain, cp.blowup_factor, final_len)) return false;
    cp.fri_final_coeffs.resize(final_len);
    for (uint32_t i = 0; i < final_len; ++i) if (!reader.ReadFp(cp.fri_final_coeffs[i])) return false;

    const uint32_t depth = Log2Exact(lde);
    cp.queries.resize(cp.num_queries);
    rand_values.resize(cp.num_queries);
    for (uint32_t q = 0; q < cp.num_queries; ++q) {
        QueryProof& qp = cp.queries[q];
        qp.trace_values.resize(cp.num_columns);
        for (uint32_t c = 0; c < cp.num_columns; ++c) if (!reader.ReadFp(qp.trace_values[c])) return false;
        if (!reader.ReadMerklePathIn(qp.trace_path, depth)) return false;
        if (!reader.ReadFp(qp.constraint_value)) return false;
        if (!reader.ReadFp(rand_values[q])) return false;
        if (!reader.ReadMerklePathIn(qp.constraint_path, depth)) return false;
        qp.fri_layers.resize(cp.fri_layers);
        uint32_t fri_depth = depth;
        for (uint32_t layer = 0; layer < cp.fri_layers; ++layer) {
            FriQueryLayer& fl = qp.fri_layers[layer];
            if (!reader.ReadFp(fl.value)) return false;
            if (!reader.ReadFp(fl.sibling_value)) return false;
            fri_depth = (fri_depth > 1) ? fri_depth - 1 : 0;
            if (!reader.ReadMerklePathIn(fl.path, fri_depth)) return false;
        }
    }
    return reader.Remaining() == 0;
}

} // namespace

bool MonoComposite5StepChainStarkVerify_TESTONLY(std::span<const unsigned char> proof_bytes,
                                                 std::span<const unsigned char> binding32)
{
    if (binding32.size() != 32) return false;
    CkdStarkProof cp;
    CompChainPublic pub;
    std::vector<Fp> rand_values;
    if (!DeserializeChainProof(proof_bytes, cp, pub, rand_values)) return false;
    if (cp.queries.size() != cp.num_queries) return false;
    if (cp.ood_trace_evals.size() != 2) return false;
    for (const auto& frame : cp.ood_trace_evals) if (frame.size() != cp.num_columns) return false;
    if (cp.ood_constraint_evals.size() != 1) return false;
    if (cp.fri_commitments.size() != cp.fri_layers) return false;

    // ---- Rebuild every band's public controls (seg bands zero-padded to 1024) + the
    //      single-column boundary set from the journal. ----
    TraceCols ctrl[CHAIN_BANDS];
    std::vector<BoundaryPoint> band_bnds[CHAIN_BANDS];
    if (!RebuildMasterBand(pub, ctrl[0], band_bnds[0])) return false;
    for (int b = 0; b < 4; ++b) {
        const bool hardened = (b < 2);
        if (!RebuildSegBand(pub.kpar[b], pub.cpar[b], pub.ki[b], pub.ir[b], pub.sidx[b], hardened,
                            ctrl[b + 1], band_bnds[b + 1])) return false;
    }

    FiatShamirChannel channel;
    AbsorbChainPreamble(channel, binding32, pub);
    channel.AbsorbDigest(cp.trace_commitment);
    uint32_t num_singles = 0;
    for (uint32_t b = 0; b < CHAIN_BANDS; ++b) num_singles += static_cast<uint32_t>(band_bnds[b].size());
    const uint32_t num_boundary = num_singles + 32;
    ChainCoeffs coeffs;
    SqueezeChainCoeffs(channel, num_boundary, coeffs);
    std::vector<BoundaryPoint> singles; std::vector<PairBoundary> pairs;
    AssembleChainBoundary(band_bnds, coeffs.bc, singles, pairs);

    channel.AbsorbDigest(cp.constraint_commitment);
    const Fp z = channel.SqueezeField();
    const Fp g = Fp::RootOfUnity(N_CHAIN);
    const Fp z_g = z * g;

    for (const auto& frame : cp.ood_trace_evals) for (const Fp& val : frame) channel.AbsorbFp(val);
    channel.AbsorbFp(cp.ood_constraint_evals[0]);

    // ---- OOD constraint composition: ALL FIVE bands' EmitConstraints (independent
    //      coefficient blocks, seg controls INTT'd over the 1024-domain) + single-column
    //      boundaries + the four composite paired-column boundaries. ----
    const uint32_t NT = NumTransitionConstraints();
    std::vector<Fp> ctrl_at_z[CHAIN_BANDS];
    for (uint32_t b = 0; b < CHAIN_BANDS; ++b) {
        ctrl_at_z[b].assign(NUM_CTRL, Fp::Zero());
        for (uint32_t c = 0; c < NUM_CTRL; ++c) {
            std::vector<Fp> pl = ctrl[b][c]; stark::INTT(pl, g); ctrl_at_z[b][c] = stark::EvaluatePolynomial(pl, z);
        }
    }
    {
        Fp acc = Fp::Zero();
        for (uint32_t b = 0; b < CHAIN_BANDS; ++b) {
            RowView v{cp.ood_trace_evals[0].data() + b * CKD_NUM_COLUMNS,
                      cp.ood_trace_evals[1].data() + b * CKD_NUM_COLUMNS, ctrl_at_z[b].data()};
            CompositionVisitor comp{coeffs.tc.data() + b * NT};
            EmitConstraints(v, comp);
            acc = acc + comp.acc;
        }
        const Fp zh = z.Pow(N_CHAIN) - Fp::One();
        if (zh.IsZero()) return false;
        Fp expected = acc * zh.Inv();
        for (const BoundaryPoint& bp : singles) {
            const Fp denom = z - g.Pow(bp.row);
            if (denom.IsZero()) return false;
            expected = expected + bp.coeff * (cp.ood_trace_evals[0][bp.col] - bp.expected) * denom.Inv();
        }
        for (const PairBoundary& pp : pairs) {
            const Fp denom = z - g.Pow(pp.row);
            if (denom.IsZero()) return false;
            expected = expected + pp.coeff * (cp.ood_trace_evals[0][pp.col_a] - cp.ood_trace_evals[0][pp.col_b]) * denom.Inv();
        }
        if (expected != cp.ood_constraint_evals[0]) return false;
    }

    std::vector<Fp> alphas, betas, gammas;
    alphas.reserve(cp.num_columns); betas.reserve(cp.num_columns);
    for (uint32_t i = 0; i < cp.num_columns; ++i) alphas.push_back(channel.SqueezeField());
    for (uint32_t i = 0; i < cp.num_columns; ++i) betas.push_back(channel.SqueezeField());
    gammas.push_back(channel.SqueezeField());
    const Fp delta = channel.SqueezeField();
    if (delta.IsZero()) return false;

    std::vector<Fp> fri_alphas;
    fri_alphas.reserve(cp.fri_layers);
    for (uint32_t i = 0; i < cp.fri_layers; ++i) { channel.AbsorbDigest(cp.fri_commitments[i]); fri_alphas.push_back(channel.SqueezeField()); }
    for (const Fp& coeff : cp.fri_final_coeffs) channel.AbsorbFp(coeff);

    if (channel.GrindingZeroBits(cp.grinding_nonce) < CKD_GRINDING_BITS) return false;
    channel.AbsorbGrindingNonce(cp.grinding_nonce);

    const uint64_t lde_domain_size = static_cast<uint64_t>(N_CHAIN) * cp.blowup_factor;
    const Fp g_lde = Fp::RootOfUnity(lde_domain_size);
    const Fp coset_shift = Fp::FromRaw(stark::COSET_SHIFT);
    if (lde_domain_size <= cp.num_queries) return false;
    std::vector<uint64_t> query_indices;
    query_indices.reserve(cp.num_queries);
    while (query_indices.size() < cp.num_queries) {
        const uint64_t idx = channel.SqueezeIndex(lde_domain_size);
        bool dup = false;
        for (uint64_t prev : query_indices) if (prev == idx) { dup = true; break; }
        if (!dup) query_indices.push_back(idx);
    }

    std::vector<Fp> deep_values;
    deep_values.reserve(cp.num_queries);
    for (uint32_t q = 0; q < cp.num_queries; ++q) {
        const QueryProof& qp = cp.queries[q];
        const uint64_t idx = query_indices[q];
        if (qp.trace_values.size() != cp.num_columns) return false;
        const auto trace_leaf = PoseidonHash(qp.trace_values.data(), qp.trace_values.size());
        if (!VerifyMerklePathLocal(cp.trace_commitment, idx, trace_leaf, qp.trace_path)) return false;
        Fp pair[2] = {qp.constraint_value, rand_values[q]};
        const auto constraint_leaf = PoseidonHash(pair, 2);
        if (!VerifyMerklePathLocal(cp.constraint_commitment, idx, constraint_leaf, qp.constraint_path)) return false;
        const Fp x = coset_shift * g_lde.Pow(idx);
        Fp deep_val;
        if (!ComputeDeepValueLocal(qp.trace_values, qp.constraint_value, cp.ood_trace_evals,
                                   cp.ood_constraint_evals, x, z, z_g, alphas, betas, gammas, deep_val))
            return false;
        deep_val = deep_val + delta * rand_values[q];
        deep_values.push_back(deep_val);
    }
    return VerifyFRILocal(cp, fri_alphas, query_indices, deep_values, lde_domain_size, coset_shift);
}

bool CompChainOodQueryPoints_TESTONLY(std::span<const unsigned char> proof_bytes,
                                      std::span<const unsigned char> binding32, CompChainOodQueryPoints& out)
{
    if (binding32.size() != 32) return false;
    CkdStarkProof cp;
    CompChainPublic pub;
    std::vector<Fp> rand_values;
    if (!DeserializeChainProof(proof_bytes, cp, pub, rand_values)) return false;
    if (cp.queries.size() != cp.num_queries) return false;
    if (cp.ood_trace_evals.size() != 2 || cp.ood_constraint_evals.size() != 1) return false;

    TraceCols ctrl[CHAIN_BANDS];
    std::vector<BoundaryPoint> band_bnds[CHAIN_BANDS];
    if (!RebuildMasterBand(pub, ctrl[0], band_bnds[0])) return false;
    for (int b = 0; b < 4; ++b) {
        if (!RebuildSegBand(pub.kpar[b], pub.cpar[b], pub.ki[b], pub.ir[b], pub.sidx[b], b < 2,
                            ctrl[b + 1], band_bnds[b + 1])) return false;
    }

    FiatShamirChannel channel;
    AbsorbChainPreamble(channel, binding32, pub);
    channel.AbsorbDigest(cp.trace_commitment);
    uint32_t num_singles = 0;
    for (uint32_t b = 0; b < CHAIN_BANDS; ++b) num_singles += static_cast<uint32_t>(band_bnds[b].size());
    ChainCoeffs coeffs;
    SqueezeChainCoeffs(channel, num_singles + 32, coeffs);

    channel.AbsorbDigest(cp.constraint_commitment);
    const Fp z = channel.SqueezeField();
    const Fp g = Fp::RootOfUnity(N_CHAIN);
    const Fp z_g = z * g;
    for (const auto& frame : cp.ood_trace_evals) for (const Fp& val : frame) channel.AbsorbFp(val);
    channel.AbsorbFp(cp.ood_constraint_evals[0]);

    out = CompChainOodQueryPoints{};
    out.z = z;
    out.z_g = z_g;
    out.omega_trace = g;
    out.alphas.resize(cp.num_columns);
    out.betas.resize(cp.num_columns);
    for (uint32_t i = 0; i < cp.num_columns; ++i) out.alphas[i] = channel.SqueezeField();
    for (uint32_t i = 0; i < cp.num_columns; ++i) out.betas[i] = channel.SqueezeField();
    out.gamma = channel.SqueezeField();
    out.delta = channel.SqueezeField();

    out.fri_alphas.resize(cp.fri_layers);
    for (uint32_t i = 0; i < cp.fri_layers; ++i) {
        channel.AbsorbDigest(cp.fri_commitments[i]);
        out.fri_alphas[i] = channel.SqueezeField();
    }
    for (const Fp& coeff : cp.fri_final_coeffs) channel.AbsorbFp(coeff);
    if (channel.GrindingZeroBits(cp.grinding_nonce) < CKD_GRINDING_BITS) return false;
    channel.AbsorbGrindingNonce(cp.grinding_nonce);

    const uint64_t lde_domain_size = static_cast<uint64_t>(N_CHAIN) * cp.blowup_factor;
    out.lde_size = lde_domain_size;
    out.g_lde = Fp::RootOfUnity(lde_domain_size);
    out.coset_shift = Fp::FromRaw(stark::COSET_SHIFT);
    out.num_columns = cp.num_columns;
    out.fri_layers = cp.fri_layers;
    out.final_len = static_cast<uint32_t>(cp.fri_final_coeffs.size());
    out.ood0 = cp.ood_trace_evals[0];
    out.ood1 = cp.ood_trace_evals[1];
    out.ood_constraint = cp.ood_constraint_evals[0];
    out.fri_final_coeffs = cp.fri_final_coeffs;
    out.rand_vals = std::move(rand_values);

    out.query_indices.reserve(cp.num_queries);
    while (out.query_indices.size() < cp.num_queries) {
        const uint64_t idx = channel.SqueezeIndex(lde_domain_size);
        bool dup = false;
        for (uint64_t prev : out.query_indices) if (prev == idx) { dup = true; break; }
        if (!dup) out.query_indices.push_back(idx);
    }
    out.constraint_vals.resize(cp.num_queries);
    out.fri_vals.assign(cp.num_queries, std::vector<Fp>(cp.fri_layers));
    out.fri_sibs.assign(cp.num_queries, std::vector<Fp>(cp.fri_layers));
    for (uint32_t q = 0; q < cp.num_queries; ++q) {
        out.constraint_vals[q] = cp.queries[q].constraint_value;
        for (uint32_t l = 0; l < cp.fri_layers; ++l) {
            out.fri_vals[q][l] = cp.queries[q].fri_layers[l].value;
            out.fri_sibs[q][l] = cp.queries[q].fri_layers[l].sibling_value;
        }
    }
    return true;
}

} // namespace QSAVE::seedproof::ckdair
