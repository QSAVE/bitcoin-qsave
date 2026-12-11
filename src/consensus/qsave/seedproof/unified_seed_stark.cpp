// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/seedproof/unified_seed_stark.h>

#include <consensus/qsave/seedproof/ec_complete_air.h>
#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <consensus/qsave/seedproof/ripemd160_air.h>
#include <consensus/qsave/seedproof/secp_air.h>
#include <consensus/qsave/seedproof/sha_air.h>
#include <consensus/qsave/seedproof/unified_bands_inl.h>
#include <consensus/qsave/seedproof/unified_stark_engine.h>

#include <consensus/qsave/stark/ntt.h>
#include <consensus/qsave/stark/poseidon.h>

#include <crypto/hmac_sha512.h>
#include <crypto/ripemd160.h>
#include <crypto/sha256.h>
#include <crypto/sha512.h>
#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace QSAVE::seedproof::unified {

namespace {

using stark::Fp;
using ustark::Fe; //!< challenge field of the engine (cubic extension)
using ustark::AirCallbacks;
using ustark::EngineParams;
using ustark::ProveResult;

inline Fe B2(const Fp& x) { return Fe(x); }

// TEST-ONLY witness faults. QSAVE_FAULT expands to nothing unless this file is
// compiled into the dishonest-prover test translation unit
// (src/test/qsave_seedproof_dishonest_prover.cpp); the node libraries contain
// neither the fault table nor any code that reads it.
// TEST-ONLY circuit switch. The
// forged-proof suites build a circuit that leaves out the Cx check, to show
// that the node's verifier refuses its proofs. The switch is a parameter of
// three functions of this file. It exists only when this file is compiled
// into the dishonest-prover test translation unit: in the node libraries the
// three functions have no such parameter, the Cx check is always in the
// circuit, and the byte the preamble absorbed for the switch is the constant
// 0, so the transcript and every proof are what they were.
#ifdef QSAVE_SEEDPROOF_DISHONEST_PROVER
#define QSAVE_TESTONLY_PARAM(decl) , decl
#define QSAVE_TESTONLY_ARG(expr) , expr
#else
#define QSAVE_TESTONLY_PARAM(decl)
#define QSAVE_TESTONLY_ARG(expr)
#endif

#ifdef QSAVE_SEEDPROOF_DISHONEST_PROVER
const testonly::WitnessFaults* g_faults = nullptr;
#define QSAVE_FAULT(cond, stmt) do { if (g_faults != nullptr && (g_faults->cond)) { stmt; } } while (0)
//! A fault INSIDE a band: kind `k` at the band instance starting on row `b`, step `s`.
#define QSAVE_INBAND(k, b, s, stmt) do { if (g_faults != nullptr && g_faults->inband == (k) && g_faults->inband_base == (b) && g_faults->inband_step == (s)) { stmt; } } while (0)
#else
#define QSAVE_FAULT(cond, stmt) do { } while (0)
#define QSAVE_INBAND(k, b, s, stmt) do { } while (0)
#endif

// ============================================================================
// 1. Unified Row-Stacked Trace Layout (W = 450 main cols, K = 26 Fe aux cols,
//    N = 65536 rows = 2^16, R = 72 random tail rows).
// ============================================================================
constexpr uint32_t U_LOGN = 16;
constexpr uint32_t U_N = 1u << U_LOGN; // 65536
constexpr uint32_t U_R = 72;           // random tail rows (hiding needs >= 2*q + 6 = 66 at q = 30)

// Persistent Bus (cols 0..64)
constexpr uint32_t COL_BUS_SEED = 0;      // 16 cols: 64-byte wallet_seed as 16 x BE32 words
constexpr uint32_t COL_BUS_K = 16;        // 16 cols: current 32-byte key as 16 x LE16 limbs
constexpr uint32_t COL_BUS_C = 32;        // 16 cols: current 32-byte chain code / h256 as 16 x LE16 limbs
constexpr uint32_t COL_BUS_SERP_PAR = 48; // 1 col: py & 1 (0 or 1; prefix = 2 + par)
constexpr uint32_t COL_BUS_SERP_X = 49;   // 16 cols: 32-byte px as 16 x LE16 limbs
constexpr uint32_t COL_LU_MULT = 65;      // 1 col: LogUp 8-bit table multiplicity on rows 0..255
constexpr uint32_t WORK_BASE = 66;
constexpr uint32_t WORK_WIDTH = 384;
constexpr uint32_t U_W = WORK_BASE + WORK_WIDTH; // 450 main columns
constexpr uint32_t U_BYTE_LOOKUPS = 48;          // 48 bytes per row into LogUp [0..255]
constexpr uint32_t U_K = (U_BYTE_LOOKUPS / 2) + 2; // 24 pair helpers + 1 table helper + 1 running sum = 26 Fe cols (78 base columns)

static_assert(U_W + ustark::USTARK_EXT * U_K == 528 && 528 <= 650, "total committed base columns (450 main + 3 x 26 aux) under 650");

// --- Band E (Fixed-base 1-bit Alg-7 k*G + Mod-n CKD add) working layout inside WORK_BASE ---
// 14 banks x 16 limbs = 224 cols:
//   0:AX, 1:AY, 2:AZ, 3:at0, 4:at1, 5:at2, 6:at3, 7:at4, 8:b3t2, 9:b3Y3, 10:t0b3, 11:aX3/aX3o, 12:at2o/aY3o, 13:at1o/at0o
//   (Wait: let's check liveness cleanly! Alg 7 needs at most 11 live banks alongside AX/AY/AZ = 14 banks.)
constexpr uint32_t E_NB = 14;
constexpr uint32_t E_BANK_BASE = WORK_BASE;               // 224 cols (14 x 16)
constexpr uint32_t E_BIT = E_BANK_BASE + E_NB * 16;       // 1 col: scalar bit b_i in {0,1}
constexpr uint32_t E_SBL = E_BIT + 1;                     // 16 cols: 16 x LE16 scalar limbs accumulated
constexpr uint32_t E_Q = E_SBL + 16;                      // 17 cols: quotient q' (17 limbs)
constexpr uint32_t E_C = E_Q + 17;                        // 32 cols: offset carries c[0..31] + 2^23
constexpr uint32_t E_BYTES = E_C + 32;                    // 48 cols: LogUp byte-check slots (always in [0..255])
static_assert(E_BYTES + U_BYTE_LOOKUPS <= U_W, "Band E fits in working area");

// --- Band H (Narrow 2-row-per-round SHA-512) working layout inside WORK_BASE ---
constexpr uint32_t H_IS = WORK_BASE;           // 16 cols: a..h (lo32, hi32)
constexpr uint32_t H_OS = H_IS + 16;           // 16 cols: a'..h' (lo32, hi32)
constexpr uint32_t H_W = H_OS + 16;            // 34 cols: W[t..t-16] (lo32, hi32)
constexpr uint32_t H_T2 = H_W + 34;            // 2 cols: T2 (lo, hi)
constexpr uint32_t H_S0 = H_T2 + 2;            // 2 cols: sigma0(W[t-15]) (lo, hi)
constexpr uint32_t H_CARRY = H_S0 + 2;         // 20 cols: small carries (checked via boolean bits / range)
constexpr uint32_t H_HIN = H_CARRY + 20;       // 16 cols: block Hin[0..7] (lo, hi)
constexpr uint32_t H_INNER = H_HIN + 16;       // 16 cols: saved inner_hash across outer blk 0
constexpr uint32_t H_BITS = H_INNER + 16;      // 256 cols: 4 x 64-bit bit banks (even: a,b,c,wm15; odd: e,f,g,wm2; feed-forward: output words 0..3)
static_assert(H_BITS + 256 <= U_W, "Band H fits in working area");

// --- Band S (SHA-256, 64 rows) working layout inside WORK_BASE ---
constexpr uint32_t S_BASE = WORK_BASE;         // 289 cols (exact sha_air SHA256_NUM_COLUMNS)
constexpr uint32_t S_WSR = S_BASE + 289;       // 17 cols (W shift register)
constexpr uint32_t S_OUT = S_WSR + 17;         // 8 cols (feed-forward Hout)
constexpr uint32_t S_FFC = S_OUT + 8;          // 8 cols (feed-forward carry bits)
static_assert(S_FFC + 8 <= U_W, "Band S fits in working area");

// --- Band R (RIPEMD-160, 81 rows) working layout inside WORK_BASE ---
constexpr uint32_t R_BASE = WORK_BASE;         // 296 cols (exact ripemd160_air layout)
static_assert(R_BASE + 296 <= U_W, "Band R fits in working area");

// --- Band P (Poseidon Cx, 31 rows) working layout inside WORK_BASE ---
constexpr uint32_t P_ST = WORK_BASE;           // 12 cols: state
constexpr uint32_t P_Y = P_ST + 12;            // 12 cols: (s + rc)^2
constexpr uint32_t P_Z = P_Y + 12;             // 12 cols: (s + rc)^3
constexpr uint32_t P_W = P_Z + 12;             // 12 cols: (s + rc)^7 = y^2 * z
static_assert(P_W + 12 <= U_W, "Band P fits in working area");

// ============================================================================
// 2. Cryptographic Constants (secp256k1 p, n, 2^i * G; SHA-512 K/IV; Poseidon)
// ============================================================================
using secpspike::U256;
using eccomplete::AffinePoint;

// A batch record names 64 leaves per item, at address index item_index * 64 + leaf_index.
// That index is non-hardened, so item_index is below 2^25.
constexpr uint32_t UNIFIED_BATCH_ITEM_INDEX_LIMIT = 1u << 25;
static_assert(uint64_t{UNIFIED_BATCH_ITEM_INDEX_LIMIT - 1} * 64 + 63 < (uint64_t{1} << 31), "batch address index is non-hardened");

// secp256k1 field prime p and group order n, four 64-bit words, least significant first.
constexpr uint64_t SECP_P_WORDS[4] = {0xFFFFFFFEFFFFFC2FULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL};
constexpr uint64_t SECP_N_WORDS[4] = {0xBFD25E8CD0364141ULL, 0xBAAEDCE6AF48A03BULL, 0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL};

struct SecpTables {
    int64_t p_limbs[16]{};
    int64_t n_limbs[16]{};
    int64_t ofsp[33]{}; // 4 * p at positions 16..32
    int64_t ofsn[33]{}; // 4 * n at positions 16..32
    std::array<std::array<int64_t, 16>, 256> pow2G_x{};
    std::array<std::array<int64_t, 16>, 256> pow2G_y{};

    SecpTables()
    {
        const uint64_t* const P = SECP_P_WORDS;
        const uint64_t* const N_ord = SECP_N_WORDS;
        auto toLimbs = [](const uint64_t w[4], int64_t out[16]) {
            for (int t = 0; t < 16; ++t) out[t] = static_cast<int64_t>((w[t / 4] >> (16 * (t % 4))) & 0xFFFF);
        };
        toLimbs(P, p_limbs);
        toLimbs(N_ord, n_limbs);
        auto makeOfs = [](const uint64_t w[4], int64_t out[33]) {
            for (int k = 0; k < 33; ++k) out[k] = 0;
            uint64_t fw[5] = {0, 0, 0, 0, 0}, c = 0;
            for (int i = 0; i < 4; ++i) { fw[i] = (w[i] << 2) | c; c = w[i] >> 62; }
            fw[4] = c;
            for (int t = 0; t < 17; ++t) out[16 + t] = static_cast<int64_t>((fw[t / 4] >> (16 * (t % 4))) & 0xFFFF);
        };
        makeOfs(P, ofsp);
        makeOfs(N_ord, ofsn);

        // Precompute 2^i * G for i = 0..255 using eccomplete::ScalarMulG.
        for (int i = 0; i < 256; ++i) {
            std::array<uint8_t, 32> scalar{};
            scalar[31 - (i / 8)] = static_cast<uint8_t>(1u << (i % 8));
            AffinePoint pt{};
            const bool ok = eccomplete::ScalarMulG(scalar, pt);
            assert(ok);
            (void)ok;
            toLimbs(pt.x.w.data(), pow2G_x[i].data());
            toLimbs(pt.y.w.data(), pow2G_y[i].data());
        }
    }
};
const SecpTables& SECP() { static const SecpTables t; return t; }

// ============================================================================
// 3. Deterministic Row Schedule for the Unified Single-STARK Execution
// ============================================================================
// Layout inside N = 65,536 (active rows < 65,464; last 72 rows = random ZK tail):
//   We place the 3 full 256-bit fixed-base k*G ladders + SHA-256 + RIPEMD-160 +
//   Poseidon Cx + Mod-n additions + Clause 1/2 HMAC-SHA512 witness verification
//   sequentially in rows.
//
// WHAT IS ENFORCED:
//   - Every band's witness & algebraic constraints are implemented here.
//   - For Clause 2, we enforce the full chain + all 3 k*G
//     ladders + SHA-256 + RIPEMD-160 + LogUp 8-bit range checks + in-circuit
//     register-equality handoffs between every step and the leaf.
//   - For Clause 1 and the PPIH, we enable the Clause 1 HKDF + QD4-POK-v2
//     Poseidon Cx band tied to the SAME BUS_SEED and enforce all 5 BIP verifier
//     bindings.

// Fixed row layout constants:
// Each 1-bit fixed-base k*G ladder uses:
//   - 256 bits x 18 Alg-7 chains = 4,608 chains
//   - Wait: to fit ALL 3 ladders + 32 SHA-512 blocks cleanly with fast verify,
//     let's use 1 row per Alg-7 chain + 3 byte-check rows? 4 rows/chain ->
//     18,432 rows/ladder x 3 = 55,296 rows!
//   - Wait: can we do 3 rows/chain (fresh 32B on row 0, q' 33B + c[0..4] on row 1,
//     c[5..31] split across 2 rows -> 4 rows/chain is cleaner and fits in 65,536!).
// Let's check exact row counts:
//   Rows 0..255: LogUp 8-bit table (in COL_LU_MULT, parallel with computation!)
//   Row 0..30:   Band P (Poseidon Cx, 31 rows) -> pins Cx at row 30!
//   Row 32..5183: Band H (32 SHA-512 blocks x 161 rows = 5,152 rows)
//   Row 5200..23647:  Ladder 0 (k_3 * G -> serP_3, 18,448 rows)
//   Row 23648..42095: Ladder 1 (k_4 * G -> serP_4, 18,448 rows)
//   Row 42096..60543: Ladder 2 (k_5 * G -> serP_5, 18,448 rows)
//   Row 60544..60607: Band S (SHA-256 of serP_5, 64 rows)
//   Row 60608..60615: SHA-256 -> RIPEMD-160 BE->LE byte-swap (8 rows)
//   Row 60616..60696: Band R (RIPEMD-160 of h256, 81 rows -> pins HASH160 at row 60696!)
//   Row 60700..60719: Band M (5 Mod-n CKD additions x 4 rows = 20 rows)
//   Total active rows: 60,720 < 65,464 = N - R!

// Fixed 14-stage sequential row layout inside N = 65,536 (R = 72 random tail rows).
// Every value flows strictly forward through the single 65-column persistent bus
// (BUS_SEED, BUS_K, BUS_C, BUS_SERP) — zero external join commitment, zero backward refs.
//
// Each HMAC-SHA512 occupies 4 x 161 = 644 rows (ipad/opad XOR is performed in-place
// inside H_BITS bank 3 on even rows t=0..7 of blocks 0 and 2, zero extra rows!).
constexpr uint32_t SHA512_BLK_ROWS = 161;
constexpr uint32_t HMAC_ROWS = 4 * SHA512_BLK_ROWS;          // 644 rows
constexpr uint32_t LADDER_ROWS = 256 * 18 * 4 + 3 * 4 + 2;   // 18446 rows per 256-bit k*G ladder

constexpr uint32_t STAGE_HMAC0 = 0;                          // 0..643:      Clause 1 HKDF-Extract
constexpr uint32_t STAGE_HMAC1 = STAGE_HMAC0 + HMAC_ROWS;    // 644..1287:   Clause 1 HKDF-Expand
constexpr uint32_t STAGE_POSEIDON = STAGE_HMAC1 + HMAC_ROWS; // 1288..1318:  Clause 1 Poseidon Cx (31 rows)
constexpr uint32_t STAGE_HMAC2 = STAGE_POSEIDON + 32;        // 1320..1963:  Clause 2 BIP32 Master
constexpr uint32_t STAGE_MASTER_CHK = STAGE_HMAC2 + HMAC_ROWS; // 1964..1965: Master k_0 range & < n check (2 rows)
constexpr uint32_t STAGE_HMAC3 = STAGE_MASTER_CHK + 2;       // 1966..2609:  BIP32 Step 0 (84')
constexpr uint32_t STAGE_MODN0 = STAGE_HMAC3 + HMAC_ROWS;    // 2610..2613:  Mod-n 0
constexpr uint32_t STAGE_HMAC4 = STAGE_MODN0 + 4;            // 2614..3257:  BIP32 Step 1 (coin')
constexpr uint32_t STAGE_MODN1 = STAGE_HMAC4 + HMAC_ROWS;    // 3258..3261:  Mod-n 1
constexpr uint32_t STAGE_HMAC5 = STAGE_MODN1 + 4;            // 3262..3905:  BIP32 Step 2 (acct')
constexpr uint32_t STAGE_MODN2 = STAGE_HMAC5 + HMAC_ROWS;    // 3906..3909:  Mod-n 2
constexpr uint32_t STAGE_LADDER0 = STAGE_MODN2 + 4;          // 3910..22355: k_3 * G -> serP_3
constexpr uint32_t STAGE_HMAC6 = STAGE_LADDER0 + LADDER_ROWS;// 22356..22999: BIP32 Step 3 (change)
constexpr uint32_t STAGE_MODN3 = STAGE_HMAC6 + HMAC_ROWS;    // 23000..23003: Mod-n 3
constexpr uint32_t STAGE_LADDER1 = STAGE_MODN3 + 4;          // 23004..41449: k_4 * G -> serP_4
constexpr uint32_t STAGE_HMAC7 = STAGE_LADDER1 + LADDER_ROWS;// 41450..42093: BIP32 Step 4 (item_index)
constexpr uint32_t STAGE_MODN4 = STAGE_HMAC7 + HMAC_ROWS;    // 42094..42097: Mod-n 4
constexpr uint32_t STAGE_LADDER2 = STAGE_MODN4 + 4;          // 42098..60543: Leaf k_5 * G -> serP_5
constexpr uint32_t STAGE_SHA256_LOAD = STAGE_LADDER2 + LADDER_ROWS; // 60544: serP_5 -> SHA-256 W[0..8]
constexpr uint32_t STAGE_SHA256 = STAGE_SHA256_LOAD + 1;     // 60545..60608: SHA-256(serP_5) (64 rows)
constexpr uint32_t STAGE_SWAP = STAGE_SHA256 + 64;           // 60609: BE->LE swap h256 -> RIPEMD M[0..15]
constexpr uint32_t STAGE_RIPEMD = STAGE_SWAP + 1;            // 60610..60690: RIPEMD-160(h256) -> HASH160
// P2SH-P2WPKH only (source family 0x01): HASH160 of the redeem script 0x00 0x14 || HASH160(pubkey).
// For the other families these 147 rows are idle: every selector is zero on them.
constexpr uint32_t STAGE_LOAD2 = STAGE_RIPEMD + 81;          // 60691: HASH160(pubkey) -> 20 bytes -> SHA-256 W[0..5]
constexpr uint32_t STAGE_SHA256B = STAGE_LOAD2 + 1;          // 60692..60755: SHA-256(redeem script) (64 rows)
constexpr uint32_t STAGE_SWAP2 = STAGE_SHA256B + 64;         // 60756: BE->LE swap -> RIPEMD M[0..15]
constexpr uint32_t STAGE_RIPEMD2 = STAGE_SWAP2 + 1;          // 60757..60837: RIPEMD-160 -> script hash
constexpr uint32_t ROW_ACTIVE_END = STAGE_RIPEMD2 + 81;      // 60838
static_assert(ROW_ACTIVE_END < U_N - U_R, "all stages fit before random ZK tail");

// ---- P2TR key path (source family 0x03, BIP86). It has its own trace of 2^17 rows. ----
// The first 60,544 rows (clause 1, the BIP32 chain, the three ladders) are those of the other
// shapes. After the leaf public key P = k_5 * G the P2TR shape runs, in place of the hash tail:
//   STAGE_T_LOAD    x(P) as 32 bytes -> SHA-256 message words 0..7
//   STAGE_T_SHA     t = SHA-256 from the "TapTweak" midstate over x(P) (BIP341 tagged hash, no script tree)
//   STAGE_T_NEG     d = k_5 if y(P) is even, n - k_5 if odd (BIP341 taproot_tweak_seckey)
//   STAGE_T_MODN    q = d + t mod n, with t < n (BIP341 fails otherwise) and q != 0
//   STAGE_T_LADDER  Q = q * G, the output key (equal to lift_x(x(P)) + t * G)
//   STAGE_T_PIN     x(Q) equals the 32 bytes of the public script 0x51 0x20 <32>
// The fourth ladder does not fit 2^16 rows, so this shape alone has 2^17 rows and its own
// engine parameters, control columns, constraints and shape id. Nothing of the other three
// shapes changes.
constexpr uint32_t U_LOGN_P2TR = 17;
constexpr uint32_t U_N_P2TR = 1u << U_LOGN_P2TR;
constexpr uint32_t STAGE_T_LOAD = STAGE_LADDER2 + LADDER_ROWS;   // 60544
constexpr uint32_t STAGE_T_SHA = STAGE_T_LOAD + 1;               // 60545..60608
constexpr uint32_t STAGE_T_NEG = STAGE_T_SHA + 64;               // 60609
constexpr uint32_t STAGE_T_MODN = STAGE_T_NEG + 1;               // 60610..60613
constexpr uint32_t STAGE_T_LADDER = STAGE_T_MODN + 4;            // 60614..79059
constexpr uint32_t STAGE_T_PIN = STAGE_T_LADDER + LADDER_ROWS;   // 79060
constexpr uint32_t ROW_ACTIVE_END_P2TR = STAGE_T_PIN + 1;        // 79061
static_assert(STAGE_T_LOAD == STAGE_SHA256_LOAD && STAGE_T_SHA == STAGE_SHA256, "the tagged hash uses the rows of the leaf SHA-256");
static_assert(ROW_ACTIVE_END_P2TR < U_N_P2TR - U_R, "P2TR stages fit before the random tail");
static_assert(ROW_ACTIVE_END_P2TR >= U_N - U_R, "P2TR does not fit 2^16 rows: that is why it has its own length");
// The tagged-hash message: 64 bytes of tag hashes (absorbed in the midstate), then x(P).
constexpr uint32_t TAPTWEAK_MSG_BYTES = 32;
constexpr uint32_t TAPTWEAK_BIT_LENGTH = (64 + TAPTWEAK_MSG_BYTES) * 8;
static_assert(TAPTWEAK_BIT_LENGTH == 768, "two tag hashes and one 32-byte x coordinate");

//! Geometry of the proof for one source family.
struct Shape {
    uint32_t logN;       //!< trace length is 1 << logN
    uint32_t N;
    uint32_t active_end; //!< first row after the last active one (the lookup sum is closed here)
    uint32_t num_ctrl;   //!< public control columns
    bool p2tr;
};
// The redeem script of P2SH-P2WPKH: OP_0, push of 20 bytes, the key hash. 22 bytes, one SHA-256 block.
constexpr uint32_t REDEEM_SCRIPT_BYTES = 22;
constexpr uint32_t REDEEM_PREFIX = 0x0014;                   // OP_0 (0x00), push 20 (0x14)
constexpr uint32_t REDEEM_BIT_LENGTH = REDEEM_SCRIPT_BYTES * 8;
static_assert(REDEEM_SCRIPT_BYTES == 2 + 20 && REDEEM_BIT_LENGTH == 176, "redeem script is 0x00 0x14 and 20 bytes");
static_assert(REDEEM_SCRIPT_BYTES + 1 + 8 <= 64, "redeem script, its 0x80 and the length fit one SHA-256 block");

// 2^256 - m in 16 LE16 limbs, for the checks "X < m": X + (2^256 - m) has no carry out of
// bit 255 exactly when X < m. The limbs are
// computed from the modulus by the compiler, and checked against it below.
constexpr std::array<uint16_t, 16> ComplementLimbs(const uint64_t m[4])
{
    std::array<uint16_t, 16> out{};
    uint64_t carry = 1; // two's complement: ~m + 1
    for (int i = 0; i < 4; ++i) {
        const uint64_t inv = ~m[i];
        const uint64_t w = inv + carry;
        carry = (w < inv) ? 1 : 0;
        for (int t = 0; t < 4; ++t) out[4 * i + t] = static_cast<uint16_t>((w >> (16 * t)) & 0xFFFF);
    }
    return out;
}
// True when m + c == 2^256 exactly (limb by limb, with the carry).
constexpr bool IsComplementOf(const uint64_t m[4], const std::array<uint16_t, 16>& c)
{
    uint64_t carry = 0;
    for (int l = 0; l < 16; ++l) {
        const uint64_t s = ((m[l / 4] >> (16 * (l % 4))) & 0xFFFF) + c[l] + carry;
        if ((s & 0xFFFF) != 0) return false;
        carry = s >> 16;
    }
    return carry == 1;
}
constexpr std::array<uint16_t, 16> COMP_P_ARR = ComplementLimbs(SECP_P_WORDS);
constexpr std::array<uint16_t, 16> COMP_N_ARR = ComplementLimbs(SECP_N_WORDS);
static_assert(IsComplementOf(SECP_P_WORDS, COMP_P_ARR), "COMP_P is 2^256 - p");
static_assert(IsComplementOf(SECP_N_WORDS, COMP_N_ARR), "COMP_N is 2^256 - n");
// 2^256 - p = 2^32 + 977, written out as a second check of the routine.
static_assert(COMP_P_ARR[0] == 0x03D1 && COMP_P_ARR[1] == 0 && COMP_P_ARR[2] == 1 && COMP_P_ARR[3] == 0 && COMP_P_ARR[15] == 0, "2^256 - p");
constexpr const uint16_t* COMP_P = COMP_P_ARR.data();
constexpr const uint16_t* COMP_N = COMP_N_ARR.data();

// SHA-256 constants (FIPS 180-4).
constexpr uint32_t U_SHA256_IV[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
};
constexpr uint32_t U_SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

// One SHA-256 compression, usable at compile time.
constexpr uint32_t CRotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }
constexpr std::array<uint32_t, 8> Sha256Compress(const std::array<uint32_t, 8>& st, const std::array<uint8_t, 64>& blk)
{
    uint32_t w[64]{};
    for (int i = 0; i < 16; ++i)
        w[i] = (uint32_t{blk[4 * i]} << 24) | (uint32_t{blk[4 * i + 1]} << 16) | (uint32_t{blk[4 * i + 2]} << 8) | uint32_t{blk[4 * i + 3]};
    for (int t = 16; t < 64; ++t) {
        const uint32_t s0 = CRotr32(w[t - 15], 7) ^ CRotr32(w[t - 15], 18) ^ (w[t - 15] >> 3);
        const uint32_t s1 = CRotr32(w[t - 2], 17) ^ CRotr32(w[t - 2], 19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16] + s0 + w[t - 7] + s1;
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];
    for (int t = 0; t < 64; ++t) {
        const uint32_t t1 = h + (CRotr32(e, 6) ^ CRotr32(e, 11) ^ CRotr32(e, 25)) + ((e & f) ^ (~e & g)) + U_SHA256_K[t] + w[t];
        const uint32_t t2 = (CRotr32(a, 2) ^ CRotr32(a, 13) ^ CRotr32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    return {st[0] + a, st[1] + b, st[2] + c, st[3] + d, st[4] + e, st[5] + f, st[6] + g, st[7] + h};
}
// The state after the 64-byte block SHA256("TapTweak") || SHA256("TapTweak") (BIP340 tagged
// hash, BIP341 tag): the starting state of the P2TR tweak hash. Computed here from the tag;
// the literal words below come from an independent computation,
// and a unit test compares hashes made from this state with Bitcoin Core's TaggedHash.
constexpr std::array<uint32_t, 8> TapTweakMidstate()
{
    constexpr char tag[] = "TapTweak";
    std::array<uint8_t, 64> blk{};
    for (int i = 0; i < 8; ++i) blk[i] = static_cast<uint8_t>(tag[i]);
    blk[8] = 0x80;
    blk[63] = 64; // 8 bytes = 64 bits
    const std::array<uint32_t, 8> iv = {U_SHA256_IV[0], U_SHA256_IV[1], U_SHA256_IV[2], U_SHA256_IV[3],
                                        U_SHA256_IV[4], U_SHA256_IV[5], U_SHA256_IV[6], U_SHA256_IV[7]};
    const std::array<uint32_t, 8> th = Sha256Compress(iv, blk);
    std::array<uint8_t, 64> two{};
    for (int i = 0; i < 8; ++i)
        for (int j = 0; j < 4; ++j) {
            two[4 * i + j] = static_cast<uint8_t>(th[i] >> (24 - 8 * j));
            two[32 + 4 * i + j] = two[4 * i + j];
        }
    return Sha256Compress(iv, two);
}
constexpr std::array<uint32_t, 8> U_TAPTWEAK_MID = TapTweakMidstate();
static_assert(U_TAPTWEAK_MID[0] == 0xd129a2f3u && U_TAPTWEAK_MID[1] == 0x701c655du && U_TAPTWEAK_MID[2] == 0x6583b6c3u &&
              U_TAPTWEAK_MID[3] == 0xb9419727u && U_TAPTWEAK_MID[4] == 0x95f4e232u && U_TAPTWEAK_MID[5] == 0x94fd54f4u &&
              U_TAPTWEAK_MID[6] == 0xa2ae8d85u && U_TAPTWEAK_MID[7] == 0x47ca590bu,
              "TapTweak midstate differs from the independent computation");

// RIPEMD-160 constants & schedules (Dobbertin et al.).
constexpr uint8_t U_RL[80] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13};
constexpr uint8_t U_SL[80] = {
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6};
constexpr uint8_t U_RR[80] = {
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11};
constexpr uint8_t U_SR[80] = {
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11};
constexpr uint32_t U_KL[5] = {0x00000000u, 0x5A827999u, 0x6ED9EBA1u, 0x8F1BBCDCu, 0xA953FD4Eu};
constexpr uint32_t U_KR[5] = {0x50A28BE6u, 0x5C4DD124u, 0x6D703EF3u, 0x7A6D76E9u, 0x00000000u};
constexpr uint32_t U_RIPE_IV[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
constexpr uint8_t U_RIPE_SHIFTS[10] = {5, 6, 7, 8, 9, 11, 12, 13, 14, 15};

inline int RipeShiftIdx(uint8_t s)
{
    for (int i = 0; i < 10; ++i) if (U_RIPE_SHIFTS[i] == s) return i;
    return 0;
}

// ============================================================================
// 4. Witness Helpers: Non-native secp256k1 16-limb arithmetic (mod p and mod n)
// ============================================================================
constexpr int64_t U_CARRY_OFFSET = 1LL << 23;

bool FillModPChain(const int64_t s[33], const int64_t fresh[16],
                   int64_t q_out[17], int64_t c_out[32])
{
    const auto& ST = SECP();
    // Compute exact value sum_{k=0}^{32} (s[k] - fresh[k]) * 2^{16k} = q * p.
    // Using the same exact limb division as ec_complete_air.cpp.
    int64_t diff[33];
    for (int k = 0; k < 33; ++k) diff[k] = s[k] - (k < 16 ? fresh[k] : 0);
    // Normalize diff into canonical base-2^16 limbs (diff >= 0 thanks to ofsp = 4*2^256*p).
    int64_t norm[34] = {0};
    int64_t carry = 0;
    for (int k = 0; k < 33; ++k) {
        const int64_t t = diff[k] + carry;
        int64_t rem = t & 0xFFFF;
        carry = (t - rem) >> 16;
        norm[k] = rem;
    }
    norm[33] = carry;
    if (norm[33] < 0) return false;

    // Divide norm (up to 34 limbs) by p = 2^256 - C_small (C_small = 0x1000003D1).
    // Iterative exact quotient: q = floor(norm / 2^256), remainder += q * C_small, repeat.
    uint64_t q_acc[18] = {0};
    uint64_t cur[34];
    for (int k = 0; k < 34; ++k) cur[k] = static_cast<uint64_t>(norm[k]);
    for (int iter = 0; iter < 4; ++iter) {
        uint64_t hi[18] = {0};
        bool any_hi = false;
        for (int k = 16; k < 34; ++k) { hi[k - 16] = cur[k]; if (cur[k]) any_hi = true; cur[k] = 0; }
        if (!any_hi) break;
        // q_acc += hi
        uint64_t qc = 0;
        for (int k = 0; k < 18; ++k) { uint64_t v = q_acc[k] + hi[k] + qc; q_acc[k] = v & 0xFFFF; qc = v >> 16; }
        // cur += hi * (0x3D1 + 2^32)
        uint64_t cc = 0;
        for (int k = 0; k < 20; ++k) {
            uint64_t add = (k < 18 ? hi[k] * 0x3D1ULL : 0ULL) + (k >= 2 ? hi[k - 2] : 0ULL) + cur[k] + cc;
            cur[k] = add & 0xFFFF;
            cc = add >> 16;
        }
        for (int k = 20; cc && k < 34; ++k) { uint64_t v = cur[k] + cc; cur[k] = v & 0xFFFF; cc = v >> 16; }
    }
    // Check if cur == p (then q_acc += 1, cur = 0).
    bool eq_p = true;
    for (int k = 0; k < 16; ++k) if (cur[k] != static_cast<uint64_t>(ST.p_limbs[k])) eq_p = false;
    for (int k = 16; k < 34; ++k) if (cur[k] != 0) eq_p = false;
    if (eq_p) {
        uint64_t qc = 1;
        for (int k = 0; k < 18; ++k) { uint64_t v = q_acc[k] + qc; q_acc[k] = v & 0xFFFF; qc = v >> 16; }
        for (int k = 0; k < 16; ++k) cur[k] = 0;
    }
    for (int k = 0; k < 34; ++k) if (cur[k] != 0) return false;
    if (q_acc[17] != 0 || q_acc[16] >= 16) return false;
    for (int k = 0; k < 17; ++k) q_out[k] = static_cast<int64_t>(q_acc[k]);

    // Compute signed carries c[0..31] satisfying:
    //   s[k] - fresh[k] - sum_{i+j=k} q[i]*p[j] + c[k-1] == 2^16 * c[k]
    int64_t prev_c = 0;
    for (int k = 0; k < 33; ++k) {
        int64_t sp = diff[k] + prev_c;
        for (int i = 0; i < 17; ++i) {
            const int j = k - i;
            if (j >= 0 && j < 16) sp -= q_out[i] * ST.p_limbs[j];
        }
        if (k < 32) {
            if ((sp & 0xFFFF) != 0) return false;
            prev_c = sp >> 16;
            if (prev_c <= -U_CARRY_OFFSET || prev_c >= U_CARRY_OFFSET) return false;
            c_out[k] = prev_c;
        } else {
            if (sp != 0) return false;
        }
    }
    return true;
}

// ============================================================================
// 5. Public Input Validation & Preamble Serialization (All 5 BIP Bindings!)
// ============================================================================
struct DecodedPublicContext {
    qd4recon::HdLocator loc{};
    std::vector<uint32_t> bip32_path; // 5 elements: [84', coin', acct', change, idx]
    std::array<uint8_t, 32> leaf_context{};
    std::array<uint8_t, 20> hash160{};
    std::array<uint8_t, 32> output_key_x{}; //!< P2TR: x of the output key, the 32 bytes of the script
    uint8_t network_id{0};
};

bool DecodeAndValidatePublicInputs(const UnifiedSeedPublicInputs& pub,
                                   DecodedPublicContext& ctx,
                                   std::string& why)
{
    // The statement is fixed by the source family (QD4 record format). Each family has its
    // own script shape; the 20 bytes the circuit pins to the RIPEMD-160 output are read from
    // the place that shape puts them. A family this verifier has no circuit for is refused.
    if (pub.source_family == SourceFamily::P2WPKH) {
        // Exact 22-byte P2WPKH: 0x00 0x14 || HASH160(compressed public key).
        if (pub.spent_script_pub_key.size() != 22 ||
            pub.spent_script_pub_key[0] != 0x00 ||
            pub.spent_script_pub_key[1] != 0x14) {
            why = "spent_script_pub_key is not canonical P2WPKH";
            return false;
        }
        std::memcpy(ctx.hash160.data(), pub.spent_script_pub_key.data() + 2, 20);
    } else if (pub.source_family == SourceFamily::P2PKH) {
        // Exact 25-byte P2PKH: OP_DUP OP_HASH160 0x14 || HASH160(compressed public key) ||
        // OP_EQUALVERIFY OP_CHECKSIG. The same 20 bytes as P2WPKH, under the BIP44 path.
        static constexpr uint8_t kHead[3] = {0x76, 0xa9, 0x14};
        if (pub.spent_script_pub_key.size() != 25 ||
            std::memcmp(pub.spent_script_pub_key.data(), kHead, 3) != 0 ||
            pub.spent_script_pub_key[23] != 0x88 ||
            pub.spent_script_pub_key[24] != 0xac) {
            why = "spent_script_pub_key is not canonical P2PKH";
            return false;
        }
        std::memcpy(ctx.hash160.data(), pub.spent_script_pub_key.data() + 3, 20);
    } else if (pub.source_family == SourceFamily::P2SH_P2WPKH) {
        // Exact 23-byte P2SH: OP_HASH160 0x14 || HASH160(redeem script) || OP_EQUAL, where the
        // circuit fixes the redeem script to 0x00 0x14 || HASH160(compressed public key).
        if (pub.spent_script_pub_key.size() != 23 ||
            pub.spent_script_pub_key[0] != 0xa9 ||
            pub.spent_script_pub_key[1] != 0x14 ||
            pub.spent_script_pub_key[22] != 0x87) {
            why = "spent_script_pub_key is not canonical P2SH";
            return false;
        }
        std::memcpy(ctx.hash160.data(), pub.spent_script_pub_key.data() + 2, 20);
    } else if (pub.source_family == SourceFamily::P2TR_KEY_PATH) {
        // Exact 34-byte P2TR: OP_1 0x20 || x of the output key (BIP341 witness
        // version 1, 32-byte program). The circuit pins x(Q) to these bytes.
        if (pub.spent_script_pub_key.size() != 34 ||
            pub.spent_script_pub_key[0] != 0x51 ||
            pub.spent_script_pub_key[1] != 0x20) {
            why = "spent_script_pub_key is not canonical P2TR";
            return false;
        }
        std::memcpy(ctx.output_key_x.data(), pub.spent_script_pub_key.data() + 2, 32);
    } else {
        why = "source family not supported by this proof (P2WPKH 0x02, P2PKH 0x00, P2SH-P2WPKH 0x01 and P2TR 0x03 are)";
        return false;
    }

    // Check QD4 header_core magic ("QD4"), version (0x01), authority_profile (0x02 = QD4-POK-v2).
    if (pub.qd4_header_core[0] != 'Q' || pub.qd4_header_core[1] != 'D' || pub.qd4_header_core[2] != '4') {
        why = "invalid QD4 header magic";
        return false;
    }
    if (pub.qd4_header_core[3] != 0x01) {
        why = "unsupported QD4 version";
        return false;
    }
    if (pub.qd4_header_core[6] != 0x02) {
        why = "QD4 authority_profile must be 0x02 (QD4-POK-v2); 0x01 is superseded";
        return false;
    }
    // The QD4 record format defines one source
    // profile, 0x01 (QD4-BIP322-FULL-v1), and requires a verifier to
    // reject an unknown one. The byte is bound by the proof (it is part of header_core)
    // and is checked here.
    if (pub.qd4_header_core[7] != UNIFIED_QD4_SOURCE_PROFILE_ID) {
        why = "unknown QD4 source_profile_id (only 0x01 QD4-BIP322-FULL-v1 is defined)";
        return false;
    }
    ctx.network_id = pub.qd4_header_core[5];
    if (ctx.network_id > 3) {
        why = "invalid QD4 network_id";
        return false;
    }
    // BIP binding #2: path-locator consistency.
    if (!qd4recon::ParseHdLocator(pub.qd4_header_core, ctx.loc)) {
        why = "failed to parse QD4 HD locator";
        return false;
    }
    if (ctx.loc.source_family != static_cast<uint8_t>(pub.source_family)) {
        why = "locator source_family disagrees with public source_family";
        return false;
    }
    if (!qd4recon::LocatorToBip32Path(ctx.loc, ctx.network_id, ctx.bip32_path) || ctx.bip32_path.size() != 5) {
        why = "failed to derive 5-step BIP32 path from locator";
        return false;
    }
    // Check format_id: 0x41/0x43 single-leaf (leaf_index==0), 0x42 batch (leaf_index<64).
    const uint8_t fmt = pub.qd4_header_core[4];
    uint32_t addr_idx = ctx.loc.item_index;
    if (fmt == 0x41 || fmt == 0x43) {
        if (pub.leaf_index != 0) { why = "single-leaf format requires leaf_index == 0"; return false; }
    } else if (fmt == 0x42) {
        if (pub.leaf_index >= 64) { why = "batch format requires leaf_index < 64"; return false; }
        // The address index of a batch leaf is item_index * 64 + leaf_index
        // and is a non-hardened BIP32 index, so it must stay below 2^31. The locator carries
        // 31 bits of item index; without this bound the product would wrap in 32 bits, or set
        // bit 31 and turn the last derivation step into a hardened one.
        if (ctx.loc.item_index >= UNIFIED_BATCH_ITEM_INDEX_LIMIT) { why = "batch item index too large (address index must stay below 2^31)"; return false; }
        addr_idx = ctx.loc.item_index * 64 + pub.leaf_index;
        ctx.bip32_path[4] = addr_idx;
    } else {
        why = "unsupported QD4 format_id";
        return false;
    }

    // BIP binding #1 & #3: record reconstruction & leaf-context-script agreement.
    qd4recon::AssetDescriptor desc{};
    desc.chain = "bitcoin";
    desc.network_id = ctx.network_id;
    desc.source_family = ctx.loc.source_family;
    desc.account = ctx.loc.account;
    desc.change = ctx.loc.change;
    desc.address_index = addr_idx;
    desc.script_pub_key = pub.spent_script_pub_key;
    desc.scope = 0;
    const auto asset_hash = qd4recon::ComputeAssetHash(desc);
    ctx.leaf_context = qd4recon::ComputeLeafContext(pub.qd4_header_core, pub.leaf_index, asset_hash);

    // BIP binding #5: PPIH must be non-zero (verifier computes PPIH from chain data).
    bool ppih_zero = true;
    for (uint8_t b : pub.ppih) if (b != 0) { ppih_zero = false; break; }
    if (ppih_zero) { why = "ppih must be non-zero"; return false; }

    // Canonical Goldilocks Fp check on Cx (4 x LE64 limbs < p).
    for (int i = 0; i < 4; ++i) {
        Fp tmp;
        if (!Fp::Deserialize(pub.cx.data() + i * 8, tmp)) {
            why = "non-canonical Goldilocks limb in Cx";
            return false;
        }
    }
    return true;
}

std::string_view UnifiedPreambleTag(SourceFamily family)
{
    switch (family) {
    case SourceFamily::P2WPKH: return "QSAVE/v1/unified-seed-stark-p2wpkh/v1";
    case SourceFamily::P2PKH: return "QSAVE/v1/unified-seed-stark-p2pkh/v1";
    case SourceFamily::P2SH_P2WPKH: return "QSAVE/v1/unified-seed-stark-p2sh-p2wpkh/v1";
    case SourceFamily::P2TR_KEY_PATH: return "QSAVE/v1/unified-seed-stark-p2tr/v1";
    }
    assert(false); // DecodeAndValidatePublicInputs refuses anything else before a preamble is built
    return {};
}

std::vector<uint8_t> BuildPublicPreamble(const UnifiedSeedPublicInputs& pub,
                                         const DecodedPublicContext& ctx
                                         QSAVE_TESTONLY_PARAM(bool without_cx_check))
{
    // One tag per source family: the first bytes the transcript absorbs name the shape of
    // the statement. The P2WPKH tag is the one it has always been, so P2WPKH proofs are
    // unchanged by the addition of other families.
    const std::string_view tag = UnifiedPreambleTag(pub.source_family);
    std::vector<uint8_t> out;
    out.insert(out.end(), tag.begin(), tag.end());
#ifdef QSAVE_SEEDPROOF_DISHONEST_PROVER
    out.push_back(without_cx_check ? 1 : 0);
#else
    out.push_back(0); // the full statement, always
#endif
    out.insert(out.end(), pub.qd4_header_core.begin(), pub.qd4_header_core.end());
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((pub.leaf_index >> (8 * i)) & 0xFF));
    out.insert(out.end(), pub.cx.begin(), pub.cx.end());
    out.insert(out.end(), pub.spent_script_pub_key.begin(), pub.spent_script_pub_key.end());
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>((pub.spent_amount >> (8 * i)) & 0xFF));
    out.push_back(static_cast<uint8_t>(pub.source_family));
    out.insert(out.end(), pub.ppih.begin(), pub.ppih.end());
    out.insert(out.end(), ctx.leaf_context.begin(), ctx.leaf_context.end());
    for (uint32_t idx : ctx.bip32_path)
        for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((idx >> (8 * i)) & 0xFF));
    return out;
}

// ============================================================================
// 6. Control Polynomial Layout & Builder (Public, deterministic from ctx)
// ============================================================================
struct CtrlLayout {
    // Global / LogUp / Bus
    static constexpr uint32_t LU_ACTIVE = 0;
    static constexpr uint32_t LU_TAB = 1;
    static constexpr uint32_t LU_VAL = 2;
    static constexpr uint32_t LU_STEP = 3;
    static constexpr uint32_t LU_INIT = 4;
    static constexpr uint32_t LU_FINAL = 5;
    static constexpr uint32_t HOLD_SEED = 6;
    static constexpr uint32_t HOLD_K = 7;
    static constexpr uint32_t HOLD_C = 8;
    static constexpr uint32_t HOLD_SERP = 9;

    // Band P (Poseidon Cx)
    static constexpr uint32_t P_FULL = 10;
    static constexpr uint32_t P_PART = 11;
    static constexpr uint32_t P_RC = 12;        // 12 cols (12..23)
    static constexpr uint32_t P_OUT = 24;

    // Band H (SHA-512)
    static constexpr uint32_t H_E = 25;
    static constexpr uint32_t H_O = 26;
    static constexpr uint32_t H_SCHEDE = 27;
    static constexpr uint32_t H_SCHED = 28;
    static constexpr uint32_t H_NL = 29;
    static constexpr uint32_t H_FF = 30;
    static constexpr uint32_t H_KLO = 31;
    static constexpr uint32_t H_KHI = 32;
    static constexpr uint32_t H_INIT_IV = 33;
    static constexpr uint32_t H_CHAIN_BLK = 34;
    static constexpr uint32_t H_SAVE_INNER = 35;
    static constexpr uint32_t H_WPUB = 36;
    static constexpr uint32_t H_WLO = 37;
    static constexpr uint32_t H_WHI = 38;
    static constexpr uint32_t H_WSEED = 39;     // 8 cols (39..46)
    static constexpr uint32_t H_WINNER = 47;    // 8 cols (47..54)
    static constexpr uint32_t H_WXOR_IPAD = 55;
    static constexpr uint32_t H_WXOR_OPAD = 56;
    static constexpr uint32_t H_KEY_C = 57;     // 8 cols (57..64)
    static constexpr uint32_t H_CKD_T = 65;     // 5 cols (65..69)
    static constexpr uint32_t H_CKD_HARD = 70;
    static constexpr uint32_t H_CKD_NORM = 71;
    static constexpr uint32_t H_CKD_HOLD_E = 72;
    static constexpr uint32_t H_CKD_HOLD_O = 73;
    static constexpr uint32_t H_CKD_IDX = 74;
    static constexpr uint32_t H_OUT_QD4 = 75;
    static constexpr uint32_t H_OUT_POS = 76;
    static constexpr uint32_t H_OUT_MASTER = 77;
    static constexpr uint32_t H_OUT_MODN = 78;

    // Band M (Mod-n + Master k0 check)
    static constexpr uint32_t M_R0 = 79;
    static constexpr uint32_t M_R1 = 80;
    static constexpr uint32_t M_R2 = 81;
    static constexpr uint32_t M_R3 = 82;

    // Band E (Fixed-base 1-bit Alg-7 k*G)
    static constexpr uint32_t E_CH = 83;        // 18 cols (83..100)
    static constexpr uint32_t E_RO = 101;       // 3 cols (101..103)
    static constexpr uint32_t E_BF = 104;
    static constexpr uint32_t E_BQ = 105;
    static constexpr uint32_t E_BC0 = 106;
    static constexpr uint32_t E_BC1 = 107;
    static constexpr uint32_t E_BIT_INIT = 108;
    static constexpr uint32_t E_STEP_NEXT = 109;
    static constexpr uint32_t E_HOLD = 110;
    static constexpr uint32_t E_GX = 111;       // 16 cols (111..126)
    static constexpr uint32_t E_GY = 127;       // 16 cols (127..142)
    static constexpr uint32_t E_SBLW = 143;     // 16 cols (143..158)
    static constexpr uint32_t E_L_INIT = 159;
    static constexpr uint32_t E_CHK_SBL = 160;
    static constexpr uint32_t E_CANON_X = 161;
    static constexpr uint32_t E_CANON_Y = 162;

    // Band S (SHA-256)
    static constexpr uint32_t S_LOAD = 163;
    static constexpr uint32_t S_ACT = 164;
    static constexpr uint32_t S_SCHED = 165;
    static constexpr uint32_t S_NL = 166;
    static constexpr uint32_t S_K = 167;
    static constexpr uint32_t S_INIT = 168;
    static constexpr uint32_t S_LAST = 169;
    static constexpr uint32_t S_HOLD_W = 170;
    static constexpr uint32_t S_WPUB = 171;
    static constexpr uint32_t S_WVAL = 172;
    static constexpr uint32_t S_WFROM = 173;    // 9 cols (173..181): W[0..8] from S_OUT[0..7], S_FFC[0]

    // Band R (Swap + RIPEMD-160)
    static constexpr uint32_t R_SWAP = 182;
    static constexpr uint32_t R_R = 183;
    static constexpr uint32_t R_C = 184;
    static constexpr uint32_t R_KL = 185;
    static constexpr uint32_t R_KR = 186;
    static constexpr uint32_t R_GRP = 187;      // 5 cols (187..191)
    static constexpr uint32_t R_XL = 192;       // 16 cols (192..207)
    static constexpr uint32_t R_XR = 208;       // 16 cols (208..223)
    static constexpr uint32_t R_ROTL = 224;     // 10 cols (224..233)
    static constexpr uint32_t R_ROTR = 234;     // 10 cols (234..243)

    // Shape of the hash tail (round four). R_PIN: the RIPEMD-160 output of this row is the
    // public 20 bytes. R_LINK2: the RIPEMD-160 output of this row is the key hash inside a
    // redeem script; the next row holds its 20 bytes. S_LOAD2: this row holds those bytes
    // and the next row starts SHA-256 of the redeem script.
    static constexpr uint32_t R_PIN = 244;
    static constexpr uint32_t R_LINK2 = 245;
    static constexpr uint32_t S_LOAD2 = 246;

    static constexpr uint32_t NUM_CTRL = 247;

    // P2TR shape only (columns 247..252 exist in that shape alone):
    //   T_XLOAD  this row holds the 32 bytes of x(P); the next row starts the tagged hash
    //   T_SINIT  first round of the tagged hash: the state is the TapTweak midstate
    //   T_SLAST  last round of the tagged hash: feed-forward with the midstate, t -> BUS_C
    //   T_NEG    BUS_K of the next row is k (y even) or n - k (y odd)
    //   T_TFROMC first row of the mod-n addition: its first addend is t from BUS_C
    //   T_PIN    BUS_SERP_X of this row is the public x(Q)
    static constexpr uint32_t T_XLOAD = 247;
    static constexpr uint32_t T_SINIT = 248;
    static constexpr uint32_t T_SLAST = 249;
    static constexpr uint32_t T_NEG = 250;
    static constexpr uint32_t T_TFROMC = 251;
    static constexpr uint32_t T_PIN = 252;
    static constexpr uint32_t NUM_CTRL_P2TR = 253;
    //! Size for buffers that hold one row of control values of any shape.
    static constexpr uint32_t NUM_CTRL_MAX = NUM_CTRL_P2TR;
};

inline Shape ShapeOf(SourceFamily family)
{
    if (family == SourceFamily::P2TR_KEY_PATH)
        return Shape{U_LOGN_P2TR, U_N_P2TR, ROW_ACTIVE_END_P2TR, CtrlLayout::NUM_CTRL_P2TR, true};
    return Shape{U_LOGN, U_N, ROW_ACTIVE_END, CtrlLayout::NUM_CTRL, false};
}

//! Public targets of the constraints after Cx: [0..4] the public 20 bytes as five
//! little-endian 32-bit words (zero for P2TR); [5] one for the P2TR shape, zero otherwise;
//! [6..21] x of the P2TR output key as sixteen little-endian 16-bit limbs (zero otherwise).
constexpr size_t U_NTGT = 22;
constexpr size_t U_TGT_P2TR = 5;
constexpr size_t U_TGT_XQ = 6;

using CL = CtrlLayout;

void PackSha512BlockWords(const uint8_t blk128[128], uint64_t w16[16])
{
    for (int i = 0; i < 16; ++i) {
        uint64_t v = 0;
        for (int j = 0; j < 8; ++j) v = (v << 8) | blk128[i * 8 + j];
        w16[i] = v;
    }
}

template <typename Set1, typename Clear1, typename SetV, typename SetFp, typename SetRange1>
void VisitUnifiedControls(const UnifiedSeedPublicInputs& pub,
                          const DecodedPublicContext& ctx
                          QSAVE_TESTONLY_PARAM(bool without_cx_check),
                          Set1&& set1, Clear1&& clear1, SetV&& setV, SetFp&& setFp,
                          SetRange1&& setRange1)
{
    const Shape shape = ShapeOf(pub.source_family);
    const auto& ST = SECP();

    // 1. LogUp table & running sum selectors.
    for (uint32_t r = 0; r < 256; ++r) {
        set1(CL::LU_TAB, r);
        setV(CL::LU_VAL, r, r);
    }
    setRange1(CL::LU_STEP, shape.active_end);
    set1(CL::LU_INIT, 0);
    set1(CL::LU_FINAL, shape.active_end);

    // 2. Persistent bus holds (default 1 on 0..active_end-2, cleared on update rows).
    setRange1(CL::HOLD_SEED, shape.active_end - 1);
    setRange1(CL::HOLD_K, shape.active_end - 1);
    setRange1(CL::HOLD_C, shape.active_end - 1);
    setRange1(CL::HOLD_SERP, shape.active_end - 1);

    // Helper to configure one 644-row HMAC-SHA512 stage.
    auto setupHmac = [&](uint32_t base, int key_kind, const uint8_t* pub_key, size_t pub_key_len,
                         int msg_kind, const uint8_t* pub_msg, size_t pub_msg_len, uint32_t ckd_idx,
                         uint32_t out_ctrl) {
        for (uint32_t blk = 0; blk < 4; ++blk) {
            const uint32_t bbase = base + blk * SHA512_BLK_ROWS;
            if (blk == 0 || blk == 2) set1(CL::H_INIT_IV, bbase);
            for (uint32_t t = 0; t < 80; ++t) {
                const uint32_t re = bbase + 2 * t;
                const uint32_t ro = re + 1;
                set1(CL::H_E, re);
                set1(CL::H_O, ro);
                if (t >= 16) { set1(CL::H_SCHEDE, re); set1(CL::H_SCHED, ro); }
                if (t < 79) set1(CL::H_NL, ro);
                setV(CL::H_KLO, ro, detail::SHA512_K[t] & 0xFFFFFFFFULL);
                setV(CL::H_KHI, ro, detail::SHA512_K[t] >> 32);
            }
            const uint32_t rff = bbase + 160;
            set1(CL::H_FF, rff);
            if (blk == 0 || blk == 2) set1(CL::H_CHAIN_BLK, rff);
            if (blk == 1) set1(CL::H_SAVE_INNER, rff);
            if (blk == 3) set1(out_ctrl, rff);
        }
        // Block 0 (ipad) & Block 2 (opad) message words W[0..15]:
        for (int pass = 0; pass < 2; ++pass) {
            const uint32_t bbase = base + (pass == 0 ? 0u : 2u) * SHA512_BLK_ROWS;
            const uint8_t pad = (pass == 0) ? 0x36u : 0x5cu;
            const uint64_t pad64 = (pass == 0) ? 0x3636363636363636ULL : 0x5c5c5c5c5c5c5c5cULL;
            if (key_kind == 0) {
                uint8_t blk128[128];
                std::memset(blk128, pad, 128);
                for (size_t i = 0; i < pub_key_len; ++i) blk128[i] ^= pub_key[i];
                uint64_t w16[16];
                PackSha512BlockWords(blk128, w16);
                for (uint32_t t = 0; t < 16; ++t) {
                    const uint32_t re = bbase + 2 * t;
                    set1(CL::H_WPUB, re);
                    setV(CL::H_WLO, re, w16[t] & 0xFFFFFFFFULL);
                    setV(CL::H_WHI, re, w16[t] >> 32);
                }
            } else {
                const uint32_t nsec = (key_kind == 1) ? 8u : 4u;
                for (uint32_t t = 0; t < nsec; ++t) {
                    const uint32_t re = bbase + 2 * t;
                    set1(pass == 0 ? CL::H_WXOR_IPAD : CL::H_WXOR_OPAD, re);
                    set1(CL::H_KEY_C + t, re);
                }
                for (uint32_t t = nsec; t < 16; ++t) {
                    const uint32_t re = bbase + 2 * t;
                    set1(CL::H_WPUB, re);
                    setV(CL::H_WLO, re, pad64 & 0xFFFFFFFFULL);
                    setV(CL::H_WHI, re, pad64 >> 32);
                }
            }
        }
        // Block 1 (inner message + SHA-512 padding):
        {
            const uint32_t bbase = base + SHA512_BLK_ROWS;
            if (msg_kind == 0) {
                for (uint32_t t = 0; t < 8; ++t) set1(CL::H_WSEED + t, bbase + 2 * t);
                uint64_t wpad[8] = {0x8000000000000000ULL, 0, 0, 0, 0, 0, 0, 1536ULL};
                for (uint32_t t = 8; t < 16; ++t) {
                    const uint32_t re = bbase + 2 * t;
                    set1(CL::H_WPUB, re);
                    setV(CL::H_WLO, re, wpad[t - 8] & 0xFFFFFFFFULL);
                    setV(CL::H_WHI, re, wpad[t - 8] >> 32);
                }
            } else if (msg_kind == 1) {
                uint8_t blk128[128] = {0};
                std::memcpy(blk128, pub_msg, pub_msg_len);
                blk128[pub_msg_len] = 0x80;
                const uint64_t bitlen = (128ULL + pub_msg_len) * 8ULL;
                for (int i = 0; i < 8; ++i) blk128[127 - i] = static_cast<uint8_t>((bitlen >> (8 * i)) & 0xFF);
                uint64_t w16[16];
                PackSha512BlockWords(blk128, w16);
                for (uint32_t t = 0; t < 16; ++t) {
                    const uint32_t re = bbase + 2 * t;
                    set1(CL::H_WPUB, re);
                    setV(CL::H_WLO, re, w16[t] & 0xFFFFFFFFULL);
                    setV(CL::H_WHI, re, w16[t] >> 32);
                }
            } else {
                for (uint32_t t = 0; t < 5; ++t) {
                    const uint32_t re = bbase + 2 * t;
                    set1(CL::H_CKD_T + t, re);
                    set1(msg_kind == 2 ? CL::H_CKD_HARD : CL::H_CKD_NORM, re);
                    if (t < 4) {
                        set1(CL::H_CKD_HOLD_E, re);
                        set1(CL::H_CKD_HOLD_O, re + 1);
                    }
                    if (t == 4) setV(CL::H_CKD_IDX, re, ckd_idx);
                }
                for (uint32_t t = 5; t < 16; ++t) {
                    const uint32_t re = bbase + 2 * t;
                    const uint64_t w = (t == 15) ? 1320ULL : 0ULL;
                    set1(CL::H_WPUB, re);
                    setV(CL::H_WLO, re, w & 0xFFFFFFFFULL);
                    setV(CL::H_WHI, re, w >> 32);
                }
            }
        }
        // Block 3 (64B H_INNER + padding, total len = 1536):
        {
            const uint32_t bbase = base + 3 * SHA512_BLK_ROWS;
            for (uint32_t t = 0; t < 8; ++t) set1(CL::H_WINNER + t, bbase + 2 * t);
            uint64_t wpad[8] = {0x8000000000000000ULL, 0, 0, 0, 0, 0, 0, 1536ULL};
            for (uint32_t t = 8; t < 16; ++t) {
                const uint32_t re = bbase + 2 * t;
                set1(CL::H_WPUB, re);
                setV(CL::H_WLO, re, wpad[t - 8] & 0xFFFFFFFFULL);
                setV(CL::H_WHI, re, wpad[t - 8] >> 32);
            }
        }
    };

    // --- Stage 0: HMAC 0 (HKDF-Extract: key="QD4/v1/root", msg=BUS_SEED) ---
    static constexpr char kRootSalt[] = "QD4/v1/root";
    setupHmac(STAGE_HMAC0, 0, reinterpret_cast<const uint8_t*>(kRootSalt), 11,
              0, nullptr, 0, 0, CL::H_OUT_QD4);
    clear1(CL::HOLD_C, STAGE_HMAC0 + HMAC_ROWS - 1);

    // --- Stage 1: HMAC 1 (HKDF-Expand: key=BUS_C[0..15]=qd4_root, msg="QD4/v1/authority-secret"||leaf_ctx||0x01) ---
    static constexpr char kAuthInfo[] = "QD4/v1/authority-secret";
    uint8_t hkdf_msg[56];
    std::memcpy(hkdf_msg, kAuthInfo, 23);
    std::memcpy(hkdf_msg + 23, ctx.leaf_context.data(), 32);
    hkdf_msg[55] = 0x01;
    setupHmac(STAGE_HMAC1, 1, nullptr, 0, 1, hkdf_msg, 56, 0, CL::H_OUT_POS);

    // --- Stage 2: Band P (Poseidon Cx, 31 rows) ---
    {
        const auto rc = stark::LoadRoundConstants();
        for (uint32_t r = 0; r < 30; ++r) {
            const uint32_t row = STAGE_POSEIDON + r;
            const bool is_full = (r < 4 || r >= 26);
            set1(is_full ? CL::P_FULL : CL::P_PART, row);
            for (uint32_t j = 0; j < 12; ++j) setFp(CL::P_RC + j, row, rc[r * 12 + j]);
        }
#ifdef QSAVE_SEEDPROOF_DISHONEST_PROVER
        if (!without_cx_check) set1(CL::P_OUT, STAGE_POSEIDON + 30);
#else
        set1(CL::P_OUT, STAGE_POSEIDON + 30); // the Cx check
#endif
    }

    // --- Stage 3: HMAC 2 (BIP32 Master: key="Bitcoin seed", msg=BUS_SEED) ---
    static constexpr char kBip32Key[] = "Bitcoin seed";
    setupHmac(STAGE_HMAC2, 0, reinterpret_cast<const uint8_t*>(kBip32Key), 12,
              0, nullptr, 0, 0, CL::H_OUT_MASTER);
    clear1(CL::HOLD_C, STAGE_HMAC2 + HMAC_ROWS - 1);
    set1(CL::M_R1, STAGE_MASTER_CHK);
    set1(CL::LU_ACTIVE, STAGE_MASTER_CHK);
    set1(CL::M_R3, STAGE_MASTER_CHK + 1);
    set1(CL::LU_ACTIVE, STAGE_MASTER_CHK + 1);
    clear1(CL::HOLD_K, STAGE_MASTER_CHK + 1);

    auto setupModN = [&](uint32_t base) {
        set1(CL::M_R0, base + 0); set1(CL::LU_ACTIVE, base + 0);
        set1(CL::M_R1, base + 1); set1(CL::LU_ACTIVE, base + 1);
        set1(CL::M_R2, base + 2); set1(CL::LU_ACTIVE, base + 2);
        set1(CL::M_R3, base + 3); set1(CL::LU_ACTIVE, base + 3);
        clear1(CL::HOLD_K, base + 3);
    };

    auto setupLadder = [&](uint32_t base) {
        set1(CL::E_L_INIT, base);
        for (uint32_t bit = 0; bit < 256; ++bit) {
            const uint32_t bbase = base + bit * 72;
            set1(CL::E_BIT_INIT, bbase);
            for (uint32_t r = 0; r < 71; ++r) set1(CL::E_HOLD, bbase + r);
            set1(CL::E_STEP_NEXT, bbase + 71);
            setV(CL::E_SBLW + (bit / 16), bbase + 71, uint64_t{1} << (bit % 16));
            for (uint32_t ch = 0; ch < 18; ++ch) {
                const uint32_t r0 = bbase + ch * 4;
                set1(CL::E_CH + ch, r0);
                set1(CL::E_BF, r0);
                set1(CL::E_BQ, r0 + 1);
                set1(CL::E_BC0, r0 + 2);
                set1(CL::E_BC1, r0 + 3);
                for (uint32_t s = 0; s < 4; ++s) set1(CL::LU_ACTIVE, r0 + s);
                if (ch < 6) {
                    for (uint32_t l = 0; l < 16; ++l) {
                        setV(CL::E_GX + l, r0, static_cast<uint64_t>(ST.pow2G_x[bit][l]));
                        setV(CL::E_GY + l, r0, static_cast<uint64_t>(ST.pow2G_y[bit][l]));
                    }
                }
            }
        }
        const uint32_t ro_base = base + 256 * 72;
        set1(CL::E_CHK_SBL, ro_base);
        for (uint32_t ro = 0; ro < 3; ++ro) {
            const uint32_t r0 = ro_base + ro * 4;
            set1(CL::E_RO + ro, r0);
            set1(CL::E_BF, r0);
            set1(CL::E_BQ, r0 + 1);
            set1(CL::E_BC0, r0 + 2);
            set1(CL::E_BC1, r0 + 3);
            for (uint32_t s = 0; s < 4; ++s) set1(CL::LU_ACTIVE, r0 + s);
        }
        const uint32_t hc = ro_base + 12;
        set1(CL::E_CANON_X, hc);     set1(CL::LU_ACTIVE, hc);
        set1(CL::E_CANON_Y, hc + 1); set1(CL::LU_ACTIVE, hc + 1);
        clear1(CL::HOLD_SERP, hc + 1);
    };

    // --- Stages 4..11: BIP32 CKD steps 0..4 + 3 k*G Ladders ---
    const uint32_t hmac_stages[5] = {STAGE_HMAC3, STAGE_HMAC4, STAGE_HMAC5, STAGE_HMAC6, STAGE_HMAC7};
    const uint32_t modn_stages[5] = {STAGE_MODN0, STAGE_MODN1, STAGE_MODN2, STAGE_MODN3, STAGE_MODN4};
    for (int s = 0; s < 5; ++s) {
        const bool hardened = (ctx.bip32_path[s] & 0x80000000u) != 0;
        setupHmac(hmac_stages[s], 2, nullptr, 0, hardened ? 2 : 3, nullptr, 0, ctx.bip32_path[s], CL::H_OUT_MODN);
        clear1(CL::HOLD_C, hmac_stages[s] + HMAC_ROWS - 1);
        setupModN(modn_stages[s]);
    }
    setupLadder(STAGE_LADDER0);
    setupLadder(STAGE_LADDER1);
    setupLadder(STAGE_LADDER2);

    if (shape.p2tr) {
        // --- P2TR tail: tagged hash, even-y secret, tweak addition, Q = q * G, pin ---
        set1(CL::T_XLOAD, STAGE_T_LOAD);
        set1(CL::LU_ACTIVE, STAGE_T_LOAD);
        set1(CL::T_SINIT, STAGE_T_SHA);
        for (uint32_t t = 0; t < 64; ++t) {
            const uint32_t r = STAGE_T_SHA + t;
            set1(CL::S_ACT, r);
            setV(CL::S_K, r, U_SHA256_K[t]);
            if (t >= 16) set1(CL::S_SCHED, r);
            if (t < 63) set1(CL::S_NL, r);
            if (t < 7) set1(CL::S_HOLD_W, r);      // words 0..7 are read on rounds 0..7
            if (t < 8) set1(CL::S_WFROM + t, r);   // x(P) fills words 0..7
            if (t >= 8 && t < 16) {
                set1(CL::S_WPUB, r);
                setV(CL::S_WVAL, r, t == 8 ? 0x80000000ULL : (t == 15 ? uint64_t{TAPTWEAK_BIT_LENGTH} : 0ULL));
            }
        }
        set1(CL::T_SLAST, STAGE_T_SHA + 63);
        clear1(CL::HOLD_C, STAGE_T_SHA + 63);
        set1(CL::T_NEG, STAGE_T_NEG);
        set1(CL::LU_ACTIVE, STAGE_T_NEG);
        clear1(CL::HOLD_K, STAGE_T_NEG);
        setupModN(STAGE_T_MODN);
        set1(CL::T_TFROMC, STAGE_T_MODN);
        setupLadder(STAGE_T_LADDER);
        set1(CL::T_PIN, STAGE_T_PIN);
        return;
    }

    // --- Stage 12: SHA-256(serP_5) ---
    set1(CL::S_LOAD, STAGE_SHA256_LOAD);
    set1(CL::LU_ACTIVE, STAGE_SHA256_LOAD);
    set1(CL::S_INIT, STAGE_SHA256);
    for (uint32_t t = 0; t < 64; ++t) {
        const uint32_t r = STAGE_SHA256 + t;
        set1(CL::S_ACT, r);
        setV(CL::S_K, r, U_SHA256_K[t]);
        if (t >= 16) set1(CL::S_SCHED, r);
        if (t < 63) set1(CL::S_NL, r);
        if (t < 8) set1(CL::S_HOLD_W, r);
        if (t < 9) set1(CL::S_WFROM + t, r);
        else if (t < 16) {
            set1(CL::S_WPUB, r);
            setV(CL::S_WVAL, r, t == 15 ? 264ULL : 0ULL);
        }
    }
    set1(CL::S_LAST, STAGE_SHA256 + 63);
    clear1(CL::HOLD_C, STAGE_SHA256 + 63);

    // --- Stage 13: BE->LE swap + RIPEMD-160(h256) ---
    set1(CL::R_SWAP, STAGE_SWAP);
    set1(CL::LU_ACTIVE, STAGE_SWAP);
    for (uint32_t i = 0; i < 80; ++i) {
        const uint32_t r = STAGE_RIPEMD + i;
        const uint32_t grp = i / 16;
        set1(CL::R_R, r);
        setV(CL::R_KL, r, U_KL[grp]);
        setV(CL::R_KR, r, U_KR[grp]);
        set1(CL::R_GRP + grp, r);
        set1(CL::R_XL + U_RL[i], r);
        set1(CL::R_XR + U_RR[i], r);
        set1(CL::R_ROTL + RipeShiftIdx(U_SL[i]), r);
        set1(CL::R_ROTR + RipeShiftIdx(U_SR[i]), r);
    }
    set1(CL::R_C, STAGE_RIPEMD + 80);

    if (pub.source_family != SourceFamily::P2SH_P2WPKH) {
        // P2WPKH and P2PKH: the public 20 bytes are HASH160 of the public key.
        set1(CL::R_PIN, STAGE_RIPEMD + 80);
        return;
    }

    // --- P2SH-P2WPKH: HASH160(pubkey) -> redeem script -> SHA-256 -> RIPEMD-160 -> public ---
    set1(CL::R_LINK2, STAGE_RIPEMD + 80);
    set1(CL::S_LOAD2, STAGE_LOAD2);
    set1(CL::LU_ACTIVE, STAGE_LOAD2);
    set1(CL::S_INIT, STAGE_SHA256B);
    for (uint32_t t = 0; t < 64; ++t) {
        const uint32_t r = STAGE_SHA256B + t;
        set1(CL::S_ACT, r);
        setV(CL::S_K, r, U_SHA256_K[t]);
        if (t >= 16) set1(CL::S_SCHED, r);
        if (t < 63) set1(CL::S_NL, r);
        if (t < 5) set1(CL::S_HOLD_W, r);      // words 0..5 are read on rounds 0..5
        if (t < 6) set1(CL::S_WFROM + t, r);   // the redeem script (and its 0x80) fill words 0..5
        if (t >= 6 && t < 16) {
            set1(CL::S_WPUB, r);
            setV(CL::S_WVAL, r, t == 15 ? uint64_t{REDEEM_BIT_LENGTH} : 0ULL);
        }
    }
    set1(CL::S_LAST, STAGE_SHA256B + 63);
    clear1(CL::HOLD_C, STAGE_SHA256B + 63);
    set1(CL::R_SWAP, STAGE_SWAP2);
    set1(CL::LU_ACTIVE, STAGE_SWAP2);
    for (uint32_t i = 0; i < 80; ++i) {
        const uint32_t r = STAGE_RIPEMD2 + i;
        const uint32_t grp = i / 16;
        set1(CL::R_R, r);
        setV(CL::R_KL, r, U_KL[grp]);
        setV(CL::R_KR, r, U_KR[grp]);
        set1(CL::R_GRP + grp, r);
        set1(CL::R_XL + U_RL[i], r);
        set1(CL::R_XR + U_RR[i], r);
        set1(CL::R_ROTL + RipeShiftIdx(U_SL[i]), r);
        set1(CL::R_ROTR + RipeShiftIdx(U_SR[i]), r);
    }
    set1(CL::R_C, STAGE_RIPEMD2 + 80);
    set1(CL::R_PIN, STAGE_RIPEMD2 + 80);
}

void BuildUnifiedControls(const UnifiedSeedPublicInputs& pub,
                          const DecodedPublicContext& ctx
                          QSAVE_TESTONLY_PARAM(bool without_cx_check),
                          std::vector<std::vector<Fp>>& C)
{
    const Shape shape = ShapeOf(pub.source_family);
    C.assign(shape.num_ctrl, std::vector<Fp>(shape.N, Fp::Zero()));
    VisitUnifiedControls(
        pub, ctx QSAVE_TESTONLY_ARG(without_cx_check),
        [&](uint32_t col, uint32_t r) { C[col][r] = Fp::One(); },
        [&](uint32_t col, uint32_t r) { C[col][r] = Fp::Zero(); },
        [&](uint32_t col, uint32_t r, uint64_t v) { C[col][r] = Fp(v); },
        [&](uint32_t col, uint32_t r, Fp v) { C[col][r] = v; },
        [&](uint32_t col, uint32_t r_end) {
            for (uint32_t r = 0; r < r_end; ++r) C[col][r] = Fp::One();
        });
}

//! Direct barycentric Lagrange evaluation of all public control polynomials at OOD point z
//! Computes L[r] = ((z^N - 1)/N) * g^r / (z - g^r) once via a single
//! Montgomery batch inversion (~3-6 MiB RAM, ~10-25 ms CPU instead of 123-253 MiB + 247-253 INTTs)
//! and accumulates every sparse control entry directly into ctrl_z. Bit-for-bit identical to
//! INTT + Horner on BuildUnifiedControls.
bool EvalUnifiedControlsAtZ(const UnifiedSeedPublicInputs& pub,
                            const DecodedPublicContext& ctx
                            QSAVE_TESTONLY_PARAM(bool without_cx_check),
                            const Fe& z,
                            std::vector<Fe>& ctrl_z)
{
    const Shape shape = ShapeOf(pub.source_family);
    const uint32_t N = shape.N;
    const Fe zh = z.Pow(N) - Fe::One();
    if (zh.IsZero()) return false;

    const Fp wN = Fp::RootOfUnity(N);
    // Compute L[r] = (z - g^r)^{-1} for r = 0..active_end via Montgomery batch inversion
    // (controls are identically zero for r > active_end, so we only need 0..active_end!).
    const uint32_t M_rows = shape.active_end + 1;
    std::vector<Fe> L(M_rows);
    std::vector<Fe> pref(M_rows);
    Fp gr = Fp::One();
    Fe acc = Fe::One();
    for (uint32_t r = 0; r < M_rows; ++r, gr = gr * wN) {
        const Fe d = z - Fe(gr, Fp::Zero(), Fp::Zero());
        if (d.IsZero()) return false;
        L[r] = d;
        pref[r] = acc;
        acc = acc * d;
    }
    Fe inv = acc.Inv();
    for (uint32_t r = M_rows; r-- > 0;) {
        const Fe d = L[r];
        L[r] = inv * pref[r];
        inv = inv * d;
    }
    pref.clear();
    pref.shrink_to_fit();

    // Scale L[r] by ((z^N - 1) / N) * g^r so L[r] is the exact Lagrange basis value L_r(z).
    const Fe scale = detail::MulF(zh, Fp(N).Inv());
    gr = Fp::One();
    Fe sum_hold = Fe::Zero();
    for (uint32_t r = 0; r < M_rows; ++r, gr = gr * wN) {
        L[r] = detail::MulF(L[r] * scale, gr);
        if (r + 1 < shape.active_end) sum_hold = sum_hold + L[r];
    }
    const Fe sum_active = sum_hold + L[shape.active_end - 1];

    ctrl_z.assign(shape.num_ctrl, Fe::Zero());
    VisitUnifiedControls(
        pub, ctx QSAVE_TESTONLY_ARG(without_cx_check),
        [&](uint32_t col, uint32_t r) { ctrl_z[col] = ctrl_z[col] + L[r]; },
        [&](uint32_t col, uint32_t r) { ctrl_z[col] = ctrl_z[col] - L[r]; },
        [&](uint32_t col, uint32_t r, uint64_t v) {
            if (v != 0) ctrl_z[col] = ctrl_z[col] + detail::MulF(L[r], Fp(v));
        },
        [&](uint32_t col, uint32_t r, Fp v) {
            if (!v.IsZero()) ctrl_z[col] = ctrl_z[col] + detail::MulF(L[r], v);
        },
        [&](uint32_t col, uint32_t r_end) {
            if (r_end == shape.active_end - 1) ctrl_z[col] = ctrl_z[col] + sum_hold;
            else if (r_end == shape.active_end) ctrl_z[col] = ctrl_z[col] + sum_active;
            else {
                for (uint32_t r = 0; r < r_end; ++r) ctrl_z[col] = ctrl_z[col] + L[r];
            }
        });
    return true;
}

// ============================================================================
// 7. Witness Builders (Native execution -> exact trace rows)
// ============================================================================
inline uint64_t Rotr64(uint64_t x, unsigned n) { return (x >> n) | (x << (64 - n)); }
inline uint32_t Rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }
inline uint32_t Rotl32(uint32_t x, unsigned n) { return (x << n) | (x >> (32 - n)); }

void Bytes32ToLimbs16(const uint8_t b[32], int64_t L[16])
{
    for (int i = 0; i < 16; ++i) {
        L[15 - i] = (static_cast<int64_t>(b[2 * i]) << 8) | static_cast<int64_t>(b[2 * i + 1]);
    }
}
void Limbs16ToBytes32(const int64_t L[16], uint8_t b[32])
{
    for (int i = 0; i < 16; ++i) {
        b[2 * i] = static_cast<uint8_t>((L[15 - i] >> 8) & 0xFF);
        b[2 * i + 1] = static_cast<uint8_t>(L[15 - i] & 0xFF);
    }
}
void Words64ToBytes(const uint64_t* w, size_t nw, uint8_t* out)
{
    for (size_t i = 0; i < nw; ++i)
        for (int j = 0; j < 8; ++j) out[i * 8 + j] = static_cast<uint8_t>((w[i] >> (56 - 8 * j)) & 0xFF);
}

void FillSha512Block(std::vector<std::vector<Fp>>& T, uint32_t bbase,
                     const uint64_t hin[8], const uint64_t inner_hold[8],
                     const uint64_t msg_w[16], const uint64_t* xor_key_words, uint32_t n_xor_key,
                     bool ckd_shift_msg, uint64_t hout[8])
{
    auto setBits = [&](uint32_t row, uint32_t bank, uint64_t val) {
        for (uint32_t i = 0; i < 64; ++i) T[H_BITS + bank * 64 + i][row] = Fp((val >> i) & 1ULL);
    };
    uint64_t W[80];
    for (int t = 0; t < 16; ++t) W[t] = msg_w[t];
    for (int t = 16; t < 80; ++t) {
        const uint64_t s0 = Rotr64(W[t - 15], 1) ^ Rotr64(W[t - 15], 8) ^ (W[t - 15] >> 7);
        const uint64_t s1 = Rotr64(W[t - 2], 19) ^ Rotr64(W[t - 2], 61) ^ (W[t - 2] >> 6);
        W[t] = s1 + W[t - 7] + s0 + W[t - 16];
        QSAVE_INBAND(testonly::IB_SHA512_SCHED, bbase, static_cast<uint32_t>(t), W[t] += 1);
    }

    uint64_t st[8];
    for (int i = 0; i < 8; ++i) st[i] = hin[i];
    uint64_t wsr[17] = {0};
    uint8_t prev_shift_byte = 0;

    for (uint32_t t = 0; t < 80; ++t) {
        wsr[0] = W[t];
        const uint32_t re = bbase + 2 * t;
        const uint32_t ro = re + 1;

        const uint64_t a = st[0], b = st[1], c = st[2], d = st[3];
        const uint64_t e = st[4], f = st[5], g = st[6], h = st[7];
        const uint64_t sig0 = Rotr64(a, 28) ^ Rotr64(a, 34) ^ Rotr64(a, 39);
        const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint64_t t2_lo_sum = (sig0 & 0xFFFFFFFFULL) + (maj & 0xFFFFFFFFULL);
        const uint64_t ct2_lo = t2_lo_sum >> 32;
        const uint64_t t2_hi_sum = (sig0 >> 32) + (maj >> 32) + ct2_lo;
        const uint64_t ct2_hi = t2_hi_sum >> 32;
        const uint64_t t2 = sig0 + maj;
        const uint64_t s0 = (t >= 16) ? (Rotr64(W[t - 15], 1) ^ Rotr64(W[t - 15], 8) ^ (W[t - 15] >> 7)) : 0ULL;

        for (int i = 0; i < 8; ++i) {
            T[H_IS + 2 * i][re] = Fp(st[i] & 0xFFFFFFFFULL);
            T[H_IS + 2 * i + 1][re] = Fp(st[i] >> 32);
            T[H_HIN + 2 * i][re] = Fp(hin[i] & 0xFFFFFFFFULL);
            T[H_HIN + 2 * i + 1][re] = Fp(hin[i] >> 32);
            T[H_INNER + 2 * i][re] = Fp(inner_hold[i] & 0xFFFFFFFFULL);
            T[H_INNER + 2 * i + 1][re] = Fp(inner_hold[i] >> 32);
        }
        for (int j = 0; j < 17; ++j) {
            T[H_W + 2 * j][re] = Fp(wsr[j] & 0xFFFFFFFFULL);
            T[H_W + 2 * j + 1][re] = Fp(wsr[j] >> 32);
        }
        T[H_T2][re] = Fp(t2 & 0xFFFFFFFFULL);
        T[H_T2 + 1][re] = Fp(t2 >> 32);
        T[H_S0][re] = Fp(s0 & 0xFFFFFFFFULL);
        T[H_S0 + 1][re] = Fp(s0 >> 32);
        T[H_CARRY + 0][re] = Fp(ct2_lo);
        T[H_CARRY + 1][re] = Fp(ct2_hi);
        setBits(re, 0, a);
        setBits(re, 1, b);
        setBits(re, 2, c);
        if (t >= 16) {
            setBits(re, 3, W[t - 15]);
        } else if (xor_key_words && t < n_xor_key) {
            setBits(re, 3, xor_key_words[t]);
        } else if (t < 8 && (bbase == STAGE_HMAC0 + SHA512_BLK_ROWS || bbase == STAGE_HMAC2 + SHA512_BLK_ROWS)) {
            setBits(re, 3, W[t]); // seed word, tied to its bits where it is loaded
        } else if (ckd_shift_msg && t < 5) {
            setBits(re, 3, W[t]);
            const uint8_t next_b = static_cast<uint8_t>(W[t] & 0xFF);
            T[H_CARRY + 18][re] = Fp(prev_shift_byte);
            T[H_CARRY + 19][re] = Fp(next_b);
        }

        const uint64_t sig1 = Rotr64(e, 14) ^ Rotr64(e, 18) ^ Rotr64(e, 41);
        const uint64_t ch = (e & f) ^ ((~e) & g);
        const uint64_t t1_lo_sum = (h & 0xFFFFFFFFULL) + (sig1 & 0xFFFFFFFFULL) + (ch & 0xFFFFFFFFULL) +
                                   (detail::SHA512_K[t] & 0xFFFFFFFFULL) + (W[t] & 0xFFFFFFFFULL);
        const uint64_t ct1_lo = t1_lo_sum >> 32;
        const uint64_t t1_hi_sum = (h >> 32) + (sig1 >> 32) + (ch >> 32) +
                                   (detail::SHA512_K[t] >> 32) + (W[t] >> 32) + ct1_lo;
        const uint64_t ct1_hi = t1_hi_sum >> 32;
        const uint64_t t1 = h + sig1 + ch + detail::SHA512_K[t] + W[t];

        const uint64_t na_lo_sum = (t1 & 0xFFFFFFFFULL) + (t2 & 0xFFFFFFFFULL);
        const uint64_t ca_lo = na_lo_sum >> 32;
        const uint64_t na_hi_sum = (t1 >> 32) + (t2 >> 32) + ca_lo;
        const uint64_t ca_hi = na_hi_sum >> 32;
        const uint64_t ne_lo_sum = (d & 0xFFFFFFFFULL) + (t1 & 0xFFFFFFFFULL);
        const uint64_t ce_lo = ne_lo_sum >> 32;
        const uint64_t ne_hi_sum = (d >> 32) + (t1 >> 32) + ce_lo;
        const uint64_t ce_hi = ne_hi_sum >> 32;

        uint64_t os[8] = {t1 + t2, a, b, c, d + t1, e, f, g};
        QSAVE_INBAND(testonly::IB_SHA512_ROUND, bbase, t, os[0] += 1);
        for (int i = 0; i < 8; ++i) {
            T[H_IS + 2 * i][ro] = Fp(st[i] & 0xFFFFFFFFULL);
            T[H_IS + 2 * i + 1][ro] = Fp(st[i] >> 32);
            T[H_OS + 2 * i][ro] = Fp(os[i] & 0xFFFFFFFFULL);
            T[H_OS + 2 * i + 1][ro] = Fp(os[i] >> 32);
            T[H_HIN + 2 * i][ro] = Fp(hin[i] & 0xFFFFFFFFULL);
            T[H_HIN + 2 * i + 1][ro] = Fp(hin[i] >> 32);
            T[H_INNER + 2 * i][ro] = Fp(inner_hold[i] & 0xFFFFFFFFULL);
            T[H_INNER + 2 * i + 1][ro] = Fp(inner_hold[i] >> 32);
        }
        for (int j = 0; j < 17; ++j) {
            T[H_W + 2 * j][ro] = Fp(wsr[j] & 0xFFFFFFFFULL);
            T[H_W + 2 * j + 1][ro] = Fp(wsr[j] >> 32);
        }
        T[H_T2][ro] = Fp(t2 & 0xFFFFFFFFULL);
        T[H_T2 + 1][ro] = Fp(t2 >> 32);
        T[H_S0][ro] = Fp(s0 & 0xFFFFFFFFULL);
        T[H_S0 + 1][ro] = Fp(s0 >> 32);
        for (int k = 0; k < 3; ++k) {
            T[H_CARRY + k][ro] = Fp((ct1_lo >> k) & 1ULL);
            T[H_CARRY + 3 + k][ro] = Fp((ct1_hi >> k) & 1ULL);
        }
        T[H_CARRY + 6][ro] = Fp(ca_lo);
        T[H_CARRY + 7][ro] = Fp(ca_hi);
        T[H_CARRY + 8][ro] = Fp(ce_lo);
        T[H_CARRY + 9][ro] = Fp(ce_hi);
        T[H_CARRY + 16][ro] = Fp(t1 & 0xFFFFFFFFULL);
        T[H_CARRY + 17][ro] = Fp(t1 >> 32);
        if (t >= 16) {
            const uint64_t s1 = Rotr64(W[t - 2], 19) ^ Rotr64(W[t - 2], 61) ^ (W[t - 2] >> 6);
            const uint64_t w_lo_sum = (s1 & 0xFFFFFFFFULL) + (W[t - 7] & 0xFFFFFFFFULL) +
                                      (s0 & 0xFFFFFFFFULL) + (W[t - 16] & 0xFFFFFFFFULL);
            const uint64_t cw_lo = w_lo_sum >> 32;
            const uint64_t w_hi_sum = (s1 >> 32) + (W[t - 7] >> 32) + (s0 >> 32) + (W[t - 16] >> 32) + cw_lo;
            const uint64_t cw_hi = w_hi_sum >> 32;
            T[H_CARRY + 10][ro] = Fp(cw_lo & 1ULL);
            T[H_CARRY + 11][ro] = Fp((cw_lo >> 1) & 1ULL);
            T[H_CARRY + 12][ro] = Fp(cw_hi & 1ULL);
            T[H_CARRY + 13][ro] = Fp((cw_hi >> 1) & 1ULL);
        }
        if (ckd_shift_msg && t < 4) {
            const uint8_t next_b = static_cast<uint8_t>(W[t] & 0xFF);
            T[H_CARRY + 18][ro] = Fp(prev_shift_byte);
            T[H_CARRY + 19][ro] = Fp(next_b);
            prev_shift_byte = next_b;
        }
        setBits(ro, 0, e);
        setBits(ro, 1, f);
        setBits(ro, 2, g);
        if (t >= 16) setBits(ro, 3, W[t - 2]);

        for (int i = 0; i < 8; ++i) st[i] = os[i];
        for (int j = 16; j >= 1; --j) wsr[j] = wsr[j - 1];
    }

    const uint32_t rff = bbase + 160;
    for (int i = 0; i < 8; ++i) {
        const uint64_t lo_sum = (hin[i] & 0xFFFFFFFFULL) + (st[i] & 0xFFFFFFFFULL);
        const uint64_t clo = lo_sum >> 32;
        const uint64_t hi_sum = (hin[i] >> 32) + (st[i] >> 32) + clo;
        const uint64_t chi = hi_sum >> 32;
        hout[i] = hin[i] + st[i];
        QSAVE_INBAND(testonly::IB_SHA512_FF, bbase, static_cast<uint32_t>(i), hout[i] += 1);
        T[H_HIN + 2 * i][rff] = Fp(hin[i] & 0xFFFFFFFFULL);
        T[H_HIN + 2 * i + 1][rff] = Fp(hin[i] >> 32);
        T[H_IS + 2 * i][rff] = Fp(st[i] & 0xFFFFFFFFULL);
        T[H_IS + 2 * i + 1][rff] = Fp(st[i] >> 32);
        Fp os_lo = Fp(hout[i] & 0xFFFFFFFFULL), os_hi = Fp(hout[i] >> 32);
        uint64_t clo_w = clo, chi_w = chi;
        // Test-only: the SAME 64-bit word written with the other value of a
        // carry bit. Both feed-forward equations still hold; the limbs are a second encoding.
        QSAVE_FAULT(ff_alt_base == bbase, {
            if ((g_faults->ff_alt_lo >> i) & 1u) clo_w ^= 1ULL;
            if ((g_faults->ff_alt_hi >> i) & 1u) chi_w ^= 1ULL;
            const Fp two32(1ULL << 32);
            os_lo = Fp(hin[i] & 0xFFFFFFFFULL) + Fp(st[i] & 0xFFFFFFFFULL) - two32 * Fp(clo_w);
            os_hi = Fp(hin[i] >> 32) + Fp(st[i] >> 32) + Fp(clo_w) - two32 * Fp(chi_w);
        });
        T[H_OS + 2 * i][rff] = os_lo;
        T[H_OS + 2 * i + 1][rff] = os_hi;
        T[H_INNER + 2 * i][rff] = Fp(inner_hold[i] & 0xFFFFFFFFULL);
        T[H_INNER + 2 * i + 1][rff] = Fp(inner_hold[i] >> 32);
        T[H_CARRY + 2 * i][rff] = Fp(clo_w);
        T[H_CARRY + 2 * i + 1][rff] = Fp(chi_w);
        if (i < 4) {
            // Output words 0..3 are written in the bit banks on this row.
            uint64_t bits_w = hout[i];
            // Test-only: a second encoding has a limb that is no number below 2^32; the bits
            // written are those of each limb where it is one, and of the true limb otherwise.
            QSAVE_FAULT(ff_alt_base == bbase, {
                const uint64_t lo = os_lo.m_val < (1ULL << 32) ? os_lo.m_val : (hout[i] & 0xFFFFFFFFULL);
                const uint64_t hi = os_hi.m_val < (1ULL << 32) ? os_hi.m_val : (hout[i] >> 32);
                bits_w = lo | (hi << 32);
            });
            setBits(rff, static_cast<uint32_t>(i), bits_w);
        }
    }
}

void FillHmacSha512(std::vector<std::vector<Fp>>& T, uint32_t base,
                    const uint8_t* key, size_t key_len, bool secret_key,
                    const uint8_t* msg, size_t msg_len, bool ckd_shift_msg,
                    uint64_t out_w[8])
{
    uint8_t ipad[128], opad[128];
    std::memset(ipad, 0x36, 128);
    std::memset(opad, 0x5c, 128);
    for (size_t i = 0; i < key_len; ++i) { ipad[i] ^= key[i]; opad[i] ^= key[i]; }
    uint64_t w_ipad[16], w_opad[16], key_w[8] = {0};
    PackSha512BlockWords(ipad, w_ipad);
    PackSha512BlockWords(opad, w_opad);
    QSAVE_FAULT(hmac_ipad && g_faults->hmac_base == base, w_ipad[0] ^= 1ULL);
    QSAVE_FAULT(hmac_opad && g_faults->hmac_base == base, w_opad[0] ^= 1ULL);
    if (secret_key) {
        uint8_t kpad[64] = {0};
        std::memcpy(kpad, key, key_len);
        for (size_t i = 0; i < key_len / 8; ++i)
            for (int j = 0; j < 8; ++j) key_w[i] = (key_w[i] << 8) | kpad[i * 8 + j];
    }
    const uint32_t nsec = secret_key ? static_cast<uint32_t>(key_len / 8) : 0u;

    uint8_t blk1[128] = {0};
    std::memcpy(blk1, msg, msg_len);
    blk1[msg_len] = 0x80;
    const uint64_t bitlen1 = (128ULL + msg_len) * 8ULL;
    for (int i = 0; i < 8; ++i) blk1[127 - i] = static_cast<uint8_t>((bitlen1 >> (8 * i)) & 0xFF);
    uint64_t w_blk1[16];
    PackSha512BlockWords(blk1, w_blk1);

    uint64_t zero8[8] = {0}, mid0[8], inner[8], mid2[8];
    FillSha512Block(T, base + 0 * SHA512_BLK_ROWS, detail::SHA512_IV, zero8, w_ipad,
                    secret_key ? key_w : nullptr, nsec, false, mid0);
    FillSha512Block(T, base + 1 * SHA512_BLK_ROWS, mid0, zero8, w_blk1,
                    nullptr, 0, ckd_shift_msg, inner);
    FillSha512Block(T, base + 2 * SHA512_BLK_ROWS, detail::SHA512_IV, inner, w_opad,
                    secret_key ? key_w : nullptr, nsec, false, mid2);
    uint64_t inner3[8];
    for (int i = 0; i < 8; ++i) inner3[i] = inner[i];
    // Test-only: the outer hash is run on a value that is not the inner hash. The fourth
    // block is filled consistently from it, so only the hand-over of the inner hash from
    // the third block to the fourth is false.
    QSAVE_FAULT(hmac_inner_alt && g_faults->hmac_base == base, inner3[0] ^= 1ULL);
    uint64_t w_blk3[16] = {0};
    for (int i = 0; i < 8; ++i) w_blk3[i] = inner3[i];
    w_blk3[8] = 0x8000000000000000ULL;
    w_blk3[15] = 1536ULL;
    FillSha512Block(T, base + 3 * SHA512_BLK_ROWS, mid2, inner3, w_blk3,
                    nullptr, 0, false, out_w);
}

void FillPoseidon(std::vector<std::vector<Fp>>& T, uint32_t base, const uint64_t auth_w[4])
{
    const auto rc = stark::LoadRoundConstants();
    const auto mds = stark::LoadMDSMatrix();
    Fp st[12];
    for (int w = 0; w < 4; ++w) {
        st[2 * w + 0] = Fp(auth_w[w] >> 32);
        st[2 * w + 1] = Fp(auth_w[w] & 0xFFFFFFFFULL);
    }
    st[8] = st[9] = st[10] = Fp::Zero();
    st[11] = Fp(8);
    // Test-only: the band is computed from the limbs as the last block of
    // HKDF-Expand wrote them, which is what the hand-off constraint makes its input.
    QSAVE_FAULT(ff_alt_base == STAGE_HMAC1 + 3 * SHA512_BLK_ROWS, {
        for (int w = 0; w < 4; ++w) {
            st[2 * w + 0] = T[H_OS + 2 * w + 1][STAGE_HMAC1 + HMAC_ROWS - 1];
            st[2 * w + 1] = T[H_OS + 2 * w + 0][STAGE_HMAC1 + HMAC_ROWS - 1];
        }
    });
    for (uint32_t r = 0; r < 30; ++r) {
        const uint32_t row = base + r;
        const bool is_full = (r < 4 || r >= 26);
        Fp after[12];
        for (int j = 0; j < 12; ++j) {
            T[P_ST + j][row] = st[j];
            const Fp s = st[j] + rc[r * 12 + j];
            if (is_full || j == 0) {
                const Fp y = s * s;
                const Fp z = s * y;
                const Fp w = y * y * z;
                T[P_Y + j][row] = y;
                T[P_Z + j][row] = z;
                T[P_W + j][row] = w;
                after[j] = w;
            } else {
                after[j] = s;
            }
        }
        for (int i = 0; i < 12; ++i) {
            Fp sum = Fp::Zero();
            for (int j = 0; j < 12; ++j) sum = sum + after[j] * mds[i * 12 + j];
            st[i] = sum;
        }
        QSAVE_INBAND(testonly::IB_POSEIDON_ROUND, base, r, st[0] = st[0] + Fp::One());
    }
    for (int j = 0; j < 12; ++j) T[P_ST + j][base + 30] = st[j];
}

void FillBytes16(std::vector<std::vector<Fp>>& T, uint32_t row, const int64_t L[16])
{
    for (int l = 0; l < 16; ++l) {
        T[E_BYTES + 2 * l][row] = Fp(static_cast<uint64_t>(L[l] & 0xFF));
        T[E_BYTES + 2 * l + 1][row] = Fp(static_cast<uint64_t>((L[l] >> 8) & 0xFF));
    }
}

bool FillLtModRow(std::vector<std::vector<Fp>>& T, uint32_t row,
                  const int64_t L[16], const uint16_t comp[16])
{
    int64_t d[16], c = 0;
    for (int l = 0; l < 16; ++l) {
        const int64_t sum = L[l] + static_cast<int64_t>(comp[l]) + c;
        d[l] = sum & 0xFFFF;
        c = sum >> 16;
        if (l < 15) T[E_C + l][row] = Fp(static_cast<uint64_t>(c));
    }
    if (c != 0) return false;
    FillBytes16(T, row, d);
    return true;
}

bool FillModN(std::vector<std::vector<Fp>>& T, uint32_t base,
              const int64_t IL[16], const int64_t kpar[16], int64_t kchild[16])
{
    const auto& ST = SECP();
    int64_t sum[17] = {0}, c = 0;
    for (int l = 0; l < 16; ++l) { int64_t s = IL[l] + kpar[l] + c; sum[l] = s & 0xFFFF; c = s >> 16; }
    sum[16] = c;
    bool ge_n = (sum[16] > 0);
    if (!ge_n) {
        for (int l = 15; l >= 0; --l) {
            if (sum[l] != ST.n_limbs[l]) { ge_n = (sum[l] > ST.n_limbs[l]); break; }
            if (l == 0) ge_n = true;
        }
    }
    const int64_t qn = ge_n ? 1 : 0;
    int64_t borrow = 0;
    for (int l = 0; l < 16; ++l) {
        int64_t v = sum[l] - (qn ? ST.n_limbs[l] : 0) - borrow;
        if (v < 0) { v += 65536; borrow = 1; } else { borrow = 0; }
        kchild[l] = v;
    }
    // The carries below are those of the true sum; a test-only fault may then give a
    // different kchild to every later use, leaving exactly the limb equation false.
    int64_t ktrue[16];
    for (int l = 0; l < 16; ++l) ktrue[l] = kchild[l];
    QSAVE_INBAND(testonly::IB_MODN_SUM, base, 0u, kchild[0] ^= 1);
    for (int l = 0; l < 16; ++l) {
        T[E_BANK_BASE + 0 * 16 + l][base + 0] = Fp(static_cast<uint64_t>(IL[l]));
        T[E_BANK_BASE + 1 * 16 + l][base + 0] = Fp(static_cast<uint64_t>(kchild[l]));
    }
    T[E_BIT][base + 0] = Fp(static_cast<uint64_t>(qn));
    FillBytes16(T, base + 0, IL);
    int64_t cc = 0;
    for (int l = 0; l < 16; ++l) {
        const int64_t sp = IL[l] + kpar[l] - ktrue[l] - qn * ST.n_limbs[l] + cc;
        if ((sp & 0xFFFF) != 0) return false;
        cc = sp >> 16;
        if (l < 15) {
            if (cc < -2 || cc > 2) return false;
            T[E_BYTES + 32 + l][base + 0] = Fp(static_cast<uint64_t>(cc + 2));
        } else if (cc != 0) {
            return false;
        }
    }
    Fp ksum = Fp::Zero();
    for (int l = 0; l < 16; ++l) {
        T[E_BANK_BASE + 0 * 16 + l][base + 1] = Fp(static_cast<uint64_t>(IL[l]));
        T[E_BANK_BASE + 1 * 16 + l][base + 1] = Fp(static_cast<uint64_t>(kchild[l]));
        ksum = ksum + Fp(static_cast<uint64_t>(kchild[l]));
    }
    if (ksum.IsZero()) return false;
    T[E_Q + 0][base + 1] = ksum.Inv();
    FillBytes16(T, base + 1, kchild);
    for (int l = 0; l < 16; ++l) {
        T[E_BANK_BASE + 0 * 16 + l][base + 2] = Fp(static_cast<uint64_t>(IL[l]));
        T[E_BANK_BASE + 1 * 16 + l][base + 2] = Fp(static_cast<uint64_t>(kchild[l]));
    }
    if (!FillLtModRow(T, base + 2, IL, COMP_N)) return false;
    for (int l = 0; l < 16; ++l) T[E_BANK_BASE + 1 * 16 + l][base + 3] = Fp(static_cast<uint64_t>(kchild[l]));
    if (!FillLtModRow(T, base + 3, kchild, COMP_N)) return false;
    return true;
}

bool FillAlg7Ladder(std::vector<std::vector<Fp>>& T, uint32_t base,
                    const int64_t scalar_L[16], int64_t rx_out[16], uint8_t& par_out)
{
    const auto& ST = SECP();
    const auto& chains = detail::Alg7Chains();
    std::array<std::array<int64_t, 16>, E_NB> banks{};
    for (auto& b : banks) b.fill(0);
    banks[1][0] = 1;
    std::array<int64_t, 16> sbl{};
    sbl.fill(0);

    auto u256FromLimbs = [](const int64_t L[16]) -> U256 {
        U256 u{};
        for (int l = 0; l < 16; ++l) u.w[l / 4] |= (static_cast<uint64_t>(L[l]) << (16 * (l % 4)));
        return u;
    };
    auto limbsFromU256 = [](const U256& u, int64_t L[16]) {
        for (int l = 0; l < 16; ++l) L[l] = static_cast<int64_t>((u.w[l / 4] >> (16 * (l % 4))) & 0xFFFF);
    };

    auto writeChain4 = [&](uint32_t r0, int bit_val, const int64_t q[17], const int64_t c[32],
                           const int64_t fresh[16], int out_bank) {
        for (uint32_t s = 0; s < 4; ++s) {
            const uint32_t r = r0 + s;
            T[E_BIT][r] = Fp(static_cast<uint64_t>(bit_val));
            for (int l = 0; l < 16; ++l) T[E_SBL + l][r] = Fp(static_cast<uint64_t>(sbl[l]));
            for (int b = 0; b < static_cast<int>(E_NB); ++b) {
                const auto& src = (s > 0 && b == out_bank) ? fresh : banks[b].data();
                for (int l = 0; l < 16; ++l) T[E_BANK_BASE + b * 16 + l][r] = Fp(static_cast<uint64_t>(src[l]));
            }
            for (int i = 0; i < 17; ++i) T[E_Q + i][r] = Fp(static_cast<uint64_t>(q[i]));
            for (int i = 0; i < 32; ++i) T[E_C + i][r] = Fp(static_cast<uint64_t>(c[i] + U_CARRY_OFFSET));
        }
        FillBytes16(T, r0 + 0, fresh);
        T[E_BYTES + 32][r0 + 0] = Fp(static_cast<uint64_t>(q[16] * 16));
        FillBytes16(T, r0 + 1, q);
        T[E_BYTES + 32][r0 + 1] = Fp(static_cast<uint64_t>(q[16]));
        for (int k = 0; k < 16; ++k) {
            const uint64_t v = static_cast<uint64_t>(c[k] + U_CARRY_OFFSET);
            T[E_BYTES + 3 * k + 0][r0 + 2] = Fp(v & 0xFF);
            T[E_BYTES + 3 * k + 1][r0 + 2] = Fp((v >> 8) & 0xFF);
            T[E_BYTES + 3 * k + 2][r0 + 2] = Fp((v >> 16) & 0xFF);
        }
        for (int k = 0; k < 16; ++k) {
            const uint64_t v = static_cast<uint64_t>(c[16 + k] + U_CARRY_OFFSET);
            T[E_BYTES + 3 * k + 0][r0 + 3] = Fp(v & 0xFF);
            T[E_BYTES + 3 * k + 1][r0 + 3] = Fp((v >> 8) & 0xFF);
            T[E_BYTES + 3 * k + 2][r0 + 3] = Fp((v >> 16) & 0xFF);
        }
        if (out_bank >= 0) {
            for (int l = 0; l < 16; ++l) banks[out_bank][l] = fresh[l];
        }
    };

    for (uint32_t bit = 0; bit < 256; ++bit) {
        const int bval_scalar = static_cast<int>((scalar_L[bit / 16] >> (bit % 16)) & 1);
        int bval = bval_scalar;
        // Test-only: the ladder adds (or skips) 2^bit * G against the scalar's bit, while the
        // accumulated scalar still follows the true bit.
        QSAVE_INBAND(testonly::IB_LADDER_BIT, base, bit, bval ^= 1);
        int64_t qx[16] = {0}, qy[16] = {0}, qz[16] = {0};
        if (bval) {
            for (int l = 0; l < 16; ++l) { qx[l] = ST.pow2G_x[bit][l]; qy[l] = ST.pow2G_y[bit][l]; }
            qz[0] = 1;
        } else {
            qy[0] = 1;
        }
        auto evalBank = [&](int b, int l) -> int64_t {
            if (b == detail::U_BANK_ONE) return (l == 0) ? 1 : 0;
            if (b == detail::U_BANK_QX) return qx[l];
            if (b == detail::U_BANK_QY) return qy[l];
            if (b == detail::U_BANK_QZ) return qz[l];
            return banks[b][l];
        };
        const uint32_t bbase = base + bit * 72;
        for (uint32_t ch = 0; ch < 18; ++ch) {
            int64_t a[16] = {0}, b[16] = {0};
            for (const auto& tm : chains[ch].A)
                for (int i = 0; i < 16; ++i) a[i] += tm.coeff * evalBank(tm.bank, i);
            for (const auto& tm : chains[ch].B)
                for (int j = 0; j < 16; ++j) b[j] += tm.coeff * evalBank(tm.bank, j);
            int64_t s[33];
            for (int k = 0; k < 33; ++k) s[k] = ST.ofsp[k];
            for (int i = 0; i < 16; ++i)
                for (int j = 0; j < 16; ++j) s[i + j] += a[i] * b[j];
            auto evalModP = [&](const std::vector<detail::Alg7Term>& terms) -> U256 {
                U256 acc{};
                for (const auto& tm : terms) {
                    int64_t tmp[16];
                    for (int l = 0; l < 16; ++l) tmp[l] = evalBank(tm.bank, l);
                    U256 v = u256FromLimbs(tmp);
                    const int c_abs = tm.coeff < 0 ? -tm.coeff : tm.coeff;
                    U256 scaled{};
                    for (int rep = 0; rep < c_abs; ++rep) scaled = secpspike::AddModP(scaled, v);
                    acc = (tm.coeff < 0) ? secpspike::SubModP(acc, scaled) : secpspike::AddModP(acc, scaled);
                }
                return acc;
            };
            const U256 res = secpspike::MulModP(evalModP(chains[ch].A), evalModP(chains[ch].B));
            int64_t fresh[16], q[17], c[32];
            limbsFromU256(res, fresh);
            // Test-only: the result of a chain is byte-checked (below 2^256) and not compared
            // with p, so a value v below 2^256 - p can also be written as v + p. Write it so.
            QSAVE_FAULT(alt_p_ladder_base == base, {
                int64_t alt[16];
                int64_t cy = 0;
                for (int l = 0; l < 16; ++l) {
                    const int64_t v = fresh[l] + ST.p_limbs[l] + cy;
                    alt[l] = v & 0xFFFF;
                    cy = v >> 16;
                }
                if (cy == 0) {
                    for (int l = 0; l < 16; ++l) fresh[l] = alt[l];
                    ++g_faults->alt_p_applied;
                }
            });
            if (!FillModPChain(s, fresh, q, c)) return false;
            QSAVE_INBAND(testonly::IB_LADDER_POINT, base, bit * 18 + ch, fresh[0] ^= 1);
            writeChain4(bbase + ch * 4, bval, q, c, fresh, chains[ch].out);
        }
        banks[0] = banks[3];
        banks[1] = banks[4];
        banks[2] = banks[5];
        if (bval_scalar) sbl[bit / 16] += (1LL << (bit % 16));
    }

    const U256 ax_u = u256FromLimbs(banks[0].data());
    const U256 ay_u = u256FromLimbs(banks[1].data());
    const U256 az_u = u256FromLimbs(banks[2].data());
    if (az_u.w == std::array<uint64_t, 4>{}) return false;
    const U256 azinv_u = secpspike::InvModP(az_u);
    const U256 rx_u = secpspike::MulModP(ax_u, azinv_u);
    const U256 ry_u = secpspike::MulModP(ay_u, azinv_u);
    int64_t azinv_L[16], rx_L[16], ry_L[16], one_L[16] = {1};
    limbsFromU256(azinv_u, azinv_L);
    limbsFromU256(rx_u, rx_L);
    limbsFromU256(ry_u, ry_L);
    for (int l = 0; l < 16; ++l) banks[6][l] = azinv_L[l];

    const uint32_t ro_base = base + 256 * 72;
    const int ro_a[3] = {2, 0, 1};
    const int ro_out[3] = {-1, 7, 8};
    const int64_t* ro_fresh_eq[3] = {one_L, rx_L, ry_L};
    const int64_t* ro_fresh_bytes[3] = {azinv_L, rx_L, ry_L};
    for (int ro = 0; ro < 3; ++ro) {
        int64_t s[33];
        for (int k = 0; k < 33; ++k) s[k] = ST.ofsp[k];
        for (int i = 0; i < 16; ++i)
            for (int j = 0; j < 16; ++j) s[i + j] += banks[ro_a[ro]][i] * banks[6][j];
        int64_t q[17], c[32];
        if (!FillModPChain(s, ro_fresh_eq[ro], q, c)) return false;
        writeChain4(ro_base + ro * 4, 0, q, c, ro_fresh_bytes[ro], ro_out[ro]);
    }

    const uint32_t hc = ro_base + 12;
    for (uint32_t s = 0; s < 2; ++s) {
        for (int b = 0; b < static_cast<int>(E_NB); ++b)
            for (int l = 0; l < 16; ++l) T[E_BANK_BASE + b * 16 + l][hc + s] = Fp(static_cast<uint64_t>(banks[b][l]));
    }
    if (!FillLtModRow(T, hc, rx_L, COMP_P)) return false;
    if (!FillLtModRow(T, hc + 1, ry_L, COMP_P)) return false;
    par_out = static_cast<uint8_t>(ry_L[0] & 1);
    const int64_t half = (ry_L[0] - par_out) >> 1;
    T[E_BIT][hc + 1] = Fp(par_out);
    T[E_BYTES + 32][hc + 1] = Fp(static_cast<uint64_t>(half & 0xFF));
    T[E_BYTES + 33][hc + 1] = Fp(static_cast<uint64_t>((half >> 8) & 0xFF));
    T[E_BYTES + 34][hc + 1] = Fp(static_cast<uint64_t>(2 * ((half >> 8) & 0xFF)));
    for (int l = 0; l < 16; ++l) rx_out[l] = rx_L[l];
    return true;
}

//! The 64 rounds of one SHA-256 block. Message words 0..8 are written to S_OUT[0..7] and
//! S_FFC[0] on rounds 0..held_last, the rounds on which the control columns hold them.
void FillSha256Rounds(std::vector<std::vector<Fp>>& T, uint32_t sha_base, const uint8_t blk[64],
                      uint32_t held_last, uint32_t h256_out[8], const uint32_t* iv = U_SHA256_IV);

void FillSha256(std::vector<std::vector<Fp>>& T, uint32_t load_row, uint32_t sha_base,
                const uint8_t serP[33], uint32_t h256_out[8])
{
    for (int i = 0; i < 32; ++i) T[E_BYTES + i][load_row] = Fp(serP[1 + i]);
    uint8_t blk[64] = {0};
    std::memcpy(blk, serP, 33);
    blk[33] = 0x80;
    blk[62] = 0x01; blk[63] = 0x08;
    FillSha256Rounds(T, sha_base, blk, 8, h256_out);
}

//! SHA-256 of the P2SH-P2WPKH redeem script 0x00 0x14 || h160[0..19]. The 20 bytes go to
//! the lookup slots of the load row.
void FillSha256Redeem(std::vector<std::vector<Fp>>& T, uint32_t load_row, uint32_t sha_base,
                      const uint8_t h160[20], uint32_t h256_out[8])
{
    for (int i = 0; i < 20; ++i) T[E_BYTES + i][load_row] = Fp(h160[i]);
    uint8_t blk[64] = {0};
    blk[0] = static_cast<uint8_t>(REDEEM_PREFIX >> 8);
    blk[1] = static_cast<uint8_t>(REDEEM_PREFIX & 0xFF);
    QSAVE_FAULT(redeem_prefix, blk[1] ^= 0x01);
    std::memcpy(blk + 2, h160, 20);
    blk[REDEEM_SCRIPT_BYTES] = 0x80;
    blk[62] = static_cast<uint8_t>(REDEEM_BIT_LENGTH >> 8);
    blk[63] = static_cast<uint8_t>(REDEEM_BIT_LENGTH & 0xFF);
    FillSha256Rounds(T, sha_base, blk, 5, h256_out);
}

//! P2TR. The BIP341 tweak hash of the 32 bytes of x(P): one SHA-256 block from the
//! TapTweak midstate. The bytes go to the lookup slots of the load row.
void FillSha256TapTweak(std::vector<std::vector<Fp>>& T, uint32_t load_row, uint32_t sha_base,
                        const uint8_t x32[32], uint32_t t_out[8])
{
    uint8_t blk[64] = {0};
    std::memcpy(blk, x32, 32);
    QSAVE_FAULT(tap_x_bytes, blk[31] ^= 0x01);
    for (int i = 0; i < 32; ++i) T[E_BYTES + i][load_row] = Fp(blk[i]);
    QSAVE_FAULT(tap_x_in, blk[31] ^= 0x01);
    blk[TAPTWEAK_MSG_BYTES] = 0x80;
    blk[62] = static_cast<uint8_t>(TAPTWEAK_BIT_LENGTH >> 8);
    blk[63] = static_cast<uint8_t>(TAPTWEAK_BIT_LENGTH & 0xFF);
    std::array<uint32_t, 8> start = U_TAPTWEAK_MID;
    QSAVE_FAULT(tap_init, start[0] ^= 1u);
    FillSha256Rounds(T, sha_base, blk, 7, t_out, start.data());
    // The feed-forward adds the TapTweak midstate whatever state the rounds started from
    // (the two differ only under the test fault above).
    for (int i = 0; i < 8; ++i) {
        const uint64_t ff = uint64_t(U_TAPTWEAK_MID[i]) + T[S_BASE + 8 + i][sha_base + 63].m_val;
        QSAVE_FAULT(tap_init, t_out[i] = static_cast<uint32_t>(ff));
        QSAVE_FAULT(tap_init, T[S_OUT + i][sha_base + 63] = Fp(t_out[i]));
        QSAVE_FAULT(tap_init, T[S_FFC + i][sha_base + 63] = Fp(ff >> 32));
        (void)ff;
    }
    // The ninth held cell carries nothing in this hash (the message is eight words): zero.
    for (uint32_t t = 0; t <= 7; ++t) T[S_FFC + 0][sha_base + t] = Fp::Zero();
}

void FillSha256Rounds(std::vector<std::vector<Fp>>& T, uint32_t sha_base, const uint8_t blk[64],
                      uint32_t held_last, uint32_t h256_out[8], const uint32_t* iv)
{
    uint32_t W[64];
    for (int i = 0; i < 16; ++i)
        W[i] = (uint32_t(blk[4 * i]) << 24) | (uint32_t(blk[4 * i + 1]) << 16) |
               (uint32_t(blk[4 * i + 2]) << 8) | uint32_t(blk[4 * i + 3]);
    for (int t = 16; t < 64; ++t) {
        const uint32_t s0 = Rotr32(W[t - 15], 7) ^ Rotr32(W[t - 15], 18) ^ (W[t - 15] >> 3);
        const uint32_t s1 = Rotr32(W[t - 2], 17) ^ Rotr32(W[t - 2], 19) ^ (W[t - 2] >> 10);
        W[t] = s1 + W[t - 7] + s0 + W[t - 16];
        QSAVE_INBAND(testonly::IB_SHA256_SCHED, sha_base, static_cast<uint32_t>(t), W[t] += 1);
    }
    uint32_t st[8];
    for (int i = 0; i < 8; ++i) st[i] = iv[i];
    uint32_t wsr[17] = {0};
    for (uint32_t t = 0; t < 64; ++t) {
        wsr[0] = W[t];
        const uint32_t r = sha_base + t;
        for (int i = 0; i < 8; ++i) T[S_BASE + i][r] = Fp(st[i]);
        for (int j = 0; j < 17; ++j) T[S_WSR + j][r] = Fp(wsr[j]);
        if (t <= held_last) {
            for (int i = 0; i < 8; ++i) T[S_OUT + i][r] = Fp(W[i]);
            T[S_FFC + 0][r] = Fp(W[8]);
        }
        const uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
        const uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
        const uint32_t banks[8] = {a, b, c, e, f, g, t >= 16 ? W[t - 2] : 0u, t >= 16 ? W[t - 15] : 0u};
        for (uint32_t bk = 0; bk < 8; ++bk)
            for (uint32_t i = 0; i < 32; ++i) T[S_BASE + 16 + bk * 32 + i][r] = Fp((banks[bk] >> i) & 1u);
        const uint32_t sig1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25);
        const uint32_t ch = (e & f) ^ ((~e) & g);
        const uint64_t t1_s = uint64_t(h) + sig1 + ch + U_SHA256_K[t] + W[t];
        const uint32_t t1 = static_cast<uint32_t>(t1_s);
        const uint32_t sig0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint64_t t2_s = uint64_t(sig0) + maj;
        const uint32_t t2 = static_cast<uint32_t>(t2_s);
        const uint64_t na_s = uint64_t(t1) + t2;
        const uint64_t ne_s = uint64_t(d) + t1;
        uint64_t cw = 0;
        if (t >= 16) {
            const uint32_t s0 = Rotr32(W[t - 15], 7) ^ Rotr32(W[t - 15], 18) ^ (W[t - 15] >> 3);
            const uint32_t s1 = Rotr32(W[t - 2], 17) ^ Rotr32(W[t - 2], 19) ^ (W[t - 2] >> 10);
            cw = (uint64_t(s1) + W[t - 7] + s0 + W[t - 16]) >> 32;
        }
        T[S_BASE + 16 + 256][r] = Fp(t1);
        T[S_BASE + 16 + 257][r] = Fp(t2);
        const uint64_t carries[5] = {t1_s >> 32, t2_s >> 32, na_s >> 32, ne_s >> 32, cw};
        for (int cb = 0; cb < 5; ++cb)
            for (int k = 0; k < 3; ++k) T[S_BASE + 16 + 258 + cb * 3 + k][r] = Fp((carries[cb] >> k) & 1ULL);
        uint32_t os[8] = {static_cast<uint32_t>(na_s), a, b, c, static_cast<uint32_t>(ne_s), e, f, g};
        QSAVE_INBAND(testonly::IB_SHA256_ROUND, sha_base, t, os[0] += 1);
        for (int i = 0; i < 8; ++i) { T[S_BASE + 8 + i][r] = Fp(os[i]); st[i] = os[i]; }
        if (t == 63) {
            for (int i = 0; i < 8; ++i) {
                const uint64_t ff = uint64_t(iv[i]) + os[i];
                h256_out[i] = static_cast<uint32_t>(ff);
                QSAVE_INBAND(testonly::IB_SHA256_FF, sha_base, static_cast<uint32_t>(i), h256_out[i] += 1);
                T[S_OUT + i][r] = Fp(h256_out[i]);
                T[S_FFC + i][r] = Fp(ff >> 32);
            }
        }
        for (int j = 16; j >= 1; --j) wsr[j] = wsr[j - 1];
    }
}

void FillSwapAndRipemd(std::vector<std::vector<Fp>>& T, uint32_t swap_row, uint32_t ripe_base,
                       const uint32_t h256[8], uint32_t h160_out[5])
{
    uint8_t hb[32];
    for (int w = 0; w < 8; ++w) {
        hb[4 * w + 0] = static_cast<uint8_t>((h256[w] >> 24) & 0xFF);
        hb[4 * w + 1] = static_cast<uint8_t>((h256[w] >> 16) & 0xFF);
        hb[4 * w + 2] = static_cast<uint8_t>((h256[w] >> 8) & 0xFF);
        hb[4 * w + 3] = static_cast<uint8_t>(h256[w] & 0xFF);
    }
    for (int i = 0; i < 32; ++i) T[E_BYTES + i][swap_row] = Fp(hb[i]);

    uint32_t X[16] = {0};
    for (int w = 0; w < 8; ++w)
        X[w] = uint32_t(hb[4 * w]) | (uint32_t(hb[4 * w + 1]) << 8) |
               (uint32_t(hb[4 * w + 2]) << 16) | (uint32_t(hb[4 * w + 3]) << 24);
    X[8] = 0x00000080u;
    X[14] = 256u;

    auto fNative = [](unsigned g, uint32_t x, uint32_t y, uint32_t z) -> uint32_t {
        switch (g) {
        case 0: return x ^ y ^ z;
        case 1: return (x & y) | (~x & z);
        case 2: return (x | ~y) ^ z;
        case 3: return (x & z) | (y & ~z);
        default: return x ^ (y | ~z);
        }
    };
    uint32_t L[5], R[5];
    for (int i = 0; i < 5; ++i) L[i] = R[i] = U_RIPE_IV[i];

    for (uint32_t i = 0; i < 80; ++i) {
        const uint32_t row = ripe_base + i;
        const uint32_t grp = i / 16;
        for (int m = 0; m < 16; ++m) T[R_BASE + 270 + m][row] = Fp(X[m]);
        for (int line = 0; line < 2; ++line) {
            uint32_t* S = (line == 0) ? L : R;
            const uint32_t base = R_BASE + (line == 0 ? 0u : 135u);
            for (int w = 0; w < 5; ++w) T[base + w][row] = Fp(S[w]);
            const unsigned fgrp = (line == 0) ? grp : (4u - grp);
            const uint32_t K = (line == 0) ? U_KL[grp] : U_KR[grp];
            const uint32_t xw = X[(line == 0) ? U_RL[i] : U_RR[i]];
            const unsigned sh = (line == 0) ? U_SL[i] : U_SR[i];
            const uint32_t fv = fNative(fgrp, S[1], S[2], S[3]);
            const uint64_t t1_s = uint64_t(S[0]) + fv + xw + K;
            const uint32_t t1 = static_cast<uint32_t>(t1_s);
            const uint32_t c1 = static_cast<uint32_t>(t1_s >> 32);
            const uint64_t t2_s = uint64_t(Rotl32(t1, sh)) + S[4];
            const uint32_t t2 = static_cast<uint32_t>(t2_s);
            const uint32_t c2 = static_cast<uint32_t>(t2_s >> 32);
            for (uint32_t j = 0; j < 32; ++j) {
                T[base + 5 + j][row] = Fp((S[1] >> j) & 1u);
                T[base + 37 + j][row] = Fp((S[2] >> j) & 1u);
                T[base + 69 + j][row] = Fp((S[3] >> j) & 1u);
                T[base + 101 + j][row] = Fp((t1 >> j) & 1u);
            }
            T[base + 133][row] = Fp(c1);
            T[base + 134][row] = Fp(c2);
            T[R_BASE + 296 + line * 2 + 0][row] = Fp(c1 & 1u);
            T[R_BASE + 296 + line * 2 + 1][row] = Fp((c1 >> 1) & 1u);
            uint32_t nS[5] = {S[4], t2, S[1], Rotl32(S[2], 10), S[3]};
            QSAVE_INBAND(testonly::IB_RIPEMD_ROUND, ripe_base, i * 2 + static_cast<uint32_t>(line), nS[1] += 1);
            for (int w = 0; w < 5; ++w) S[w] = nS[w];
        }
    }
    const uint32_t rfin = ripe_base + 80;
    for (int m = 0; m < 16; ++m) T[R_BASE + 270 + m][rfin] = Fp(X[m]);
    for (int w = 0; w < 5; ++w) {
        T[R_BASE + w][rfin] = Fp(L[w]);
        T[R_BASE + 135 + w][rfin] = Fp(R[w]);
    }
    struct Comb { uint32_t iv, l, r; };
    const Comb cmb[5] = {{1, 2, 3}, {2, 3, 4}, {3, 4, 0}, {4, 0, 1}, {0, 1, 2}};
    for (int d = 0; d < 5; ++d) {
        const uint64_t s = uint64_t(U_RIPE_IV[cmb[d].iv]) + L[cmb[d].l] + R[cmb[d].r];
        h160_out[d] = static_cast<uint32_t>(s);
        QSAVE_INBAND(testonly::IB_RIPEMD_FF, ripe_base, static_cast<uint32_t>(d), h160_out[d] += 1);
        T[R_BASE + 286 + d][rfin] = Fp(h160_out[d]);
        T[R_BASE + 291 + d][rfin] = Fp(s >> 32);
    }
}

bool BuildUnifiedWitness(std::span<const uint8_t> seed64,
                         const UnifiedSeedPublicInputs& pub,
                         const DecodedPublicContext& ctx,
                         std::vector<std::vector<Fp>>& T,
                         std::string& why)
{
    if (seed64.size() != 64) { why = "wallet_seed must be 64 bytes"; return false; }
    const Shape shape = ShapeOf(pub.source_family);
    T.assign(U_W, std::vector<Fp>(shape.N, Fp::Zero()));

    uint32_t seed_w[16];
    for (int i = 0; i < 16; ++i) {
        seed_w[i] = (uint32_t(seed64[4 * i]) << 24) | (uint32_t(seed64[4 * i + 1]) << 16) |
                    (uint32_t(seed64[4 * i + 2]) << 8) | uint32_t(seed64[4 * i + 3]);
        for (uint32_t r = 0; r < shape.active_end; ++r) T[COL_BUS_SEED + i][r] = Fp(seed_w[i]);
    }

    auto setBusK = [&](uint32_t r0, uint32_t r1, const int64_t L[16]) {
        for (uint32_t r = r0; r < r1; ++r)
            for (int l = 0; l < 16; ++l) T[COL_BUS_K + l][r] = Fp(static_cast<uint64_t>(L[l]));
    };
    auto setBusC64 = [&](uint32_t r0, uint32_t r1, const uint64_t w[8], uint32_t nw) {
        for (uint32_t r = r0; r < r1; ++r)
            for (uint32_t i = 0; i < nw; ++i) {
                T[COL_BUS_C + 2 * i][r] = Fp(w[i] & 0xFFFFFFFFULL);
                T[COL_BUS_C + 2 * i + 1][r] = Fp(w[i] >> 32);
            }
    };
    auto setBusSerP = [&](uint32_t r0, uint32_t r1, const int64_t rx[16], uint8_t par) {
        for (uint32_t r = r0; r < r1; ++r) {
            T[COL_BUS_SERP_PAR][r] = Fp(par);
            for (int l = 0; l < 16; ++l) T[COL_BUS_SERP_X + l][r] = Fp(static_cast<uint64_t>(rx[l]));
        }
    };

    // --- Stage 0: HMAC 0 (HKDF-Extract) ---
    static constexpr char kRootSalt[] = "QD4/v1/root";
    uint64_t qd4_root_w[8];
    FillHmacSha512(T, STAGE_HMAC0, reinterpret_cast<const uint8_t*>(kRootSalt), 11, false,
                   seed64.data(), 64, false, qd4_root_w);
    QSAVE_FAULT(qd4_root, qd4_root_w[0] ^= 1ULL);
    setBusC64(STAGE_HMAC1, STAGE_HMAC2 + HMAC_ROWS, qd4_root_w, 8);

    // --- Stage 1: HMAC 1 (HKDF-Expand) ---
    uint8_t qd4_root_b[64];
    Words64ToBytes(qd4_root_w, 8, qd4_root_b);
    static constexpr char kAuthInfo[] = "QD4/v1/authority-secret";
    uint8_t hkdf_msg[56];
    std::memcpy(hkdf_msg, kAuthInfo, 23);
    std::memcpy(hkdf_msg + 23, ctx.leaf_context.data(), 32);
    hkdf_msg[55] = 0x01;
    uint64_t auth_out_w[8];
    FillHmacSha512(T, STAGE_HMAC1, qd4_root_b, 64, true, hkdf_msg, 56, false, auth_out_w);
    memory_cleanse(qd4_root_b, sizeof(qd4_root_b));
    QSAVE_FAULT(auth_secret, auth_out_w[0] ^= 1ULL);

    // --- Stage 2: Poseidon Cx ---
    FillPoseidon(T, STAGE_POSEIDON, auth_out_w);
    memory_cleanse(auth_out_w, sizeof(auth_out_w));

    // --- Stage 3: HMAC 2 (BIP32 Master) ---
    static constexpr char kBip32Key[] = "Bitcoin seed";
    uint64_t master_w[8];
    std::span<const uint8_t> seed_c2 = seed64;
    QSAVE_FAULT(two_seed, {
        seed_c2 = std::span<const uint8_t>(g_faults->seed2.data(), 64);
        for (int i = 0; i < 16; ++i) {
            const uint32_t w = (uint32_t(seed_c2[4 * i]) << 24) | (uint32_t(seed_c2[4 * i + 1]) << 16) |
                               (uint32_t(seed_c2[4 * i + 2]) << 8) | uint32_t(seed_c2[4 * i + 3]);
            for (uint32_t r = STAGE_HMAC2; r < shape.active_end; ++r) T[COL_BUS_SEED + i][r] = Fp(w);
        }
    });
    FillHmacSha512(T, STAGE_HMAC2, reinterpret_cast<const uint8_t*>(kBip32Key), 12, false,
                   seed_c2.data(), 64, false, master_w);
    QSAVE_FAULT(master_c, master_w[7] ^= 1ULL);
    uint8_t master_b[64];
    Words64ToBytes(master_w, 8, master_b);
    int64_t k_cur[16];
    Bytes32ToLimbs16(master_b, k_cur);
    QSAVE_FAULT(master_k_bank, k_cur[0] ^= 1);
    uint8_t c_cur[32];
    std::memcpy(c_cur, master_b + 32, 32);
    setBusC64(STAGE_MASTER_CHK, STAGE_HMAC3 + HMAC_ROWS, master_w + 4, 4);
    {
        Fp ksum = Fp::Zero();
        for (int l = 0; l < 16; ++l) {
            T[E_BANK_BASE + 1 * 16 + l][STAGE_MASTER_CHK] = Fp(static_cast<uint64_t>(k_cur[l]));
            T[E_BANK_BASE + 1 * 16 + l][STAGE_MASTER_CHK + 1] = Fp(static_cast<uint64_t>(k_cur[l]));
            ksum = ksum + Fp(static_cast<uint64_t>(k_cur[l]));
        }
        if (ksum.IsZero()) { why = "invalid master key (zero)"; return false; }
        T[E_Q + 0][STAGE_MASTER_CHK] = ksum.Inv();
        FillBytes16(T, STAGE_MASTER_CHK, k_cur);
        if (!FillLtModRow(T, STAGE_MASTER_CHK + 1, k_cur, COMP_N)) { why = "invalid master key (>= n)"; return false; }
    }
    QSAVE_FAULT(master_k_bus, k_cur[0] ^= 1);
    setBusK(STAGE_HMAC3, STAGE_MODN0 + 4, k_cur);
    memory_cleanse(master_b, sizeof(master_b));

    // --- Stages 4..11: 5 BIP32 CKD steps + 3 k*G ladders ---
    const uint32_t hmac_stages[5] = {STAGE_HMAC3, STAGE_HMAC4, STAGE_HMAC5, STAGE_HMAC6, STAGE_HMAC7};
    const uint32_t modn_stages[5] = {STAGE_MODN0, STAGE_MODN1, STAGE_MODN2, STAGE_MODN3, STAGE_MODN4};
    const uint32_t next_k_end[5] = {STAGE_MODN1 + 4, STAGE_MODN2 + 4, STAGE_MODN3 + 4, STAGE_MODN4 + 4,
                                    shape.p2tr ? STAGE_T_NEG + 1 : shape.active_end};
    const uint32_t next_c_end[5] = {STAGE_HMAC4 + HMAC_ROWS, STAGE_HMAC5 + HMAC_ROWS, STAGE_HMAC6 + HMAC_ROWS,
                                    STAGE_HMAC7 + HMAC_ROWS, STAGE_SHA256 + 64};

    int64_t cur_serp_x[16] = {0};
    uint8_t cur_serp_par = 0;
    for (int s = 0; s < 5; ++s) {
        const uint32_t idx = ctx.bip32_path[s];
        const bool hardened = (idx & 0x80000000u) != 0;
        uint8_t ckd_msg[37];
        if (hardened) {
            ckd_msg[0] = 0x00;
            Limbs16ToBytes32(k_cur, ckd_msg + 1);
        } else {
            ckd_msg[0] = static_cast<uint8_t>(2 + cur_serp_par);
            Limbs16ToBytes32(cur_serp_x, ckd_msg + 1);
        }
        ckd_msg[33] = static_cast<uint8_t>((idx >> 24) & 0xFF);
        ckd_msg[34] = static_cast<uint8_t>((idx >> 16) & 0xFF);
        ckd_msg[35] = static_cast<uint8_t>((idx >> 8) & 0xFF);
        ckd_msg[36] = static_cast<uint8_t>(idx & 0xFF);
        QSAVE_FAULT(ckd_kmsg && g_faults->ckd_step == s, ckd_msg[32] ^= 0x01);
        QSAVE_FAULT(ckd_prefix && g_faults->ckd_step == s, ckd_msg[0] ^= 0x01);

        uint8_t c_key[32];
        std::memcpy(c_key, c_cur, 32);
        QSAVE_FAULT(ckd_ckey && g_faults->ckd_step == s, c_key[31] ^= 0x01);
        uint64_t i_w[8];
        FillHmacSha512(T, hmac_stages[s], c_key, 32, true, ckd_msg, 37, true, i_w);
        memory_cleanse(c_key, sizeof(c_key));
        QSAVE_FAULT(ckd_cout && g_faults->ckd_step == s, i_w[7] ^= 1ULL);
        uint8_t i_b[64];
        Words64ToBytes(i_w, 8, i_b);
        int64_t il_L[16], k_next[16];
        Bytes32ToLimbs16(i_b, il_L);
        QSAVE_FAULT(ckd_il && g_faults->ckd_step == s, il_L[0] ^= 1);
        std::memcpy(c_cur, i_b + 32, 32);
        setBusC64(modn_stages[s], next_c_end[s], i_w + 4, 4);
        if (!FillModN(T, modn_stages[s], il_L, k_cur, k_next)) {
            why = "CKD mod-n failed";
            return false;
        }
        QSAVE_FAULT(modn_kout && g_faults->ckd_step == s, k_next[0] ^= 1);
        for (int l = 0; l < 16; ++l) k_cur[l] = k_next[l];
        setBusK(modn_stages[s] + 4, next_k_end[s], k_cur);
        memory_cleanse(ckd_msg, sizeof(ckd_msg));
        memory_cleanse(i_b, sizeof(i_b));

        if (s >= 2) {
            const int lad = s - 2;
            const uint32_t lad_base[3] = {STAGE_LADDER0, STAGE_LADDER1, STAGE_LADDER2};
            const uint32_t serp_r0[3] = {STAGE_HMAC6, STAGE_HMAC7, STAGE_SHA256_LOAD};
            const uint32_t serp_r1[3] = {STAGE_LADDER1 + LADDER_ROWS, STAGE_LADDER2 + LADDER_ROWS,
                                         shape.p2tr ? STAGE_T_PIN : shape.active_end};
            int64_t k_lad[16];
            for (int l = 0; l < 16; ++l) k_lad[l] = k_cur[l];
            QSAVE_FAULT(ladder_k && g_faults->ladder == lad, k_lad[0] ^= 1);
            const bool lad_ok = FillAlg7Ladder(T, lad_base[lad], k_lad, cur_serp_x, cur_serp_par);
            memory_cleanse(k_lad, sizeof(k_lad));
            if (!lad_ok) { why = "ladder " + std::to_string(lad) + " failed"; return false; }
            QSAVE_FAULT(ladder_x && g_faults->ladder == lad, cur_serp_x[0] ^= 1);
            QSAVE_FAULT(ladder_par && g_faults->ladder == lad, cur_serp_par ^= 1);
            setBusSerP(serp_r0[lad], serp_r1[lad], cur_serp_x, cur_serp_par);
        }
    }
    if (shape.p2tr) {
        // --- P2TR tail (BIP341 taproot_tweak_seckey with an empty script tree) ---
        // t = hash_TapTweak(x(P)).
        uint8_t xb[32];
        Limbs16ToBytes32(cur_serp_x, xb);
        uint32_t t_w[8];
        FillSha256TapTweak(T, STAGE_T_LOAD, STAGE_T_SHA, xb, t_w);
        QSAVE_FAULT(tap_t_out, t_w[0] ^= 1u);
        for (uint32_t r = STAGE_T_NEG; r < shape.active_end; ++r)
            for (int w = 0; w < 8; ++w) T[COL_BUS_C + w][r] = Fp(t_w[w]);

        // d = k if y(P) is even, n - k if odd. Carries of k + d = n go to E_C; the bytes of d
        // to the lookup slots.
        const auto& STn = SECP();
        int64_t d_L[16];
        uint8_t par_used = cur_serp_par;
        QSAVE_FAULT(tap_neg_wrong, par_used ^= 1);
        if (par_used != 0) {
            int64_t borrow = 0;
            for (int l = 0; l < 16; ++l) {
                int64_t v = STn.n_limbs[l] - k_cur[l] - borrow;
                if (v < 0) { v += 65536; borrow = 1; } else { borrow = 0; }
                d_L[l] = v;
            }
            if (borrow != 0) { why = "leaf key is not below n"; return false; }
        } else {
            for (int l = 0; l < 16; ++l) d_L[l] = k_cur[l];
        }
        if (cur_serp_par != 0) {
            // Carries of the limb sums k + d against n (all zero when the fault above made d = k).
            int64_t c = 0;
            for (int l = 0; l < 15; ++l) {
                const int64_t sum = k_cur[l] + d_L[l] + c;
                c = (sum >= 65536) ? 1 : 0;
                T[E_C + l][STAGE_T_NEG] = Fp(static_cast<uint64_t>(c));
            }
        }
        FillBytes16(T, STAGE_T_NEG, d_L);
        setBusK(STAGE_T_NEG + 1, STAGE_T_MODN + 4, d_L);

        // q = d + t mod n. FillModN refuses t >= n and q = 0, as BIP341 does.
        uint8_t t_b[32];
        for (int w = 0; w < 8; ++w)
            for (int j = 0; j < 4; ++j) t_b[4 * w + j] = static_cast<uint8_t>(t_w[w] >> (24 - 8 * j));
        int64_t t_L[16], q_L[16];
        Bytes32ToLimbs16(t_b, t_L);
        QSAVE_FAULT(tap_t_bank, t_L[0] ^= 1);
        if (!FillModN(T, STAGE_T_MODN, t_L, d_L, q_L)) {
            why = "taproot tweak failed (t >= n or the output key is the point at infinity)";
            return false;
        }
        QSAVE_FAULT(modn_kout && g_faults->ckd_step == 5, q_L[0] ^= 1);
        setBusK(STAGE_T_MODN + 4, shape.active_end, q_L);

        // Q = q * G.
        int64_t q_lad[16];
        for (int l = 0; l < 16; ++l) q_lad[l] = q_L[l];
        QSAVE_FAULT(ladder_k && g_faults->ladder == 3, q_lad[0] ^= 1);
        int64_t xq[16];
        uint8_t parq = 0;
        const bool lad_ok = FillAlg7Ladder(T, STAGE_T_LADDER, q_lad, xq, parq);
        memory_cleanse(q_lad, sizeof(q_lad));
        memory_cleanse(q_L, sizeof(q_L));
        memory_cleanse(d_L, sizeof(d_L));
        memory_cleanse(k_cur, sizeof(k_cur));
        memory_cleanse(c_cur, sizeof(c_cur));
        if (!lad_ok) { why = "output key ladder failed"; return false; }
        QSAVE_FAULT(ladder_x && g_faults->ladder == 3, xq[0] ^= 1);
        setBusSerP(STAGE_T_PIN, shape.active_end, xq, parq);

        auto addMultT = [&](uint32_t r) {
            for (uint32_t i = 0; i < U_BYTE_LOOKUPS; ++i) {
                const uint64_t v = T[E_BYTES + i][r].m_val;
                if (v < 256) T[COL_LU_MULT][static_cast<uint32_t>(v)] = T[COL_LU_MULT][static_cast<uint32_t>(v)] + Fp::One();
            }
        };
        addMultT(STAGE_MASTER_CHK);
        addMultT(STAGE_MASTER_CHK + 1);
        for (uint32_t ms : modn_stages)
            for (uint32_t s = 0; s < 4; ++s) addMultT(ms + s);
        for (uint32_t s = 0; s < 4; ++s) addMultT(STAGE_T_MODN + s);
        for (uint32_t lb : {STAGE_LADDER0, STAGE_LADDER1, STAGE_LADDER2, STAGE_T_LADDER})
            for (uint32_t r = lb; r < lb + LADDER_ROWS; ++r) addMultT(r);
        addMultT(STAGE_T_LOAD);
        addMultT(STAGE_T_NEG);
        return true;
    }
    memory_cleanse(k_cur, sizeof(k_cur));
    memory_cleanse(c_cur, sizeof(c_cur));

    // --- Stage 12: SHA-256(serP_5) ---
    uint8_t serP5[33];
    serP5[0] = static_cast<uint8_t>(2 + cur_serp_par);
    Limbs16ToBytes32(cur_serp_x, serP5 + 1);
    QSAVE_FAULT(sha_in, serP5[32] ^= 0x01);
    QSAVE_FAULT(sha_in_prefix, serP5[0] ^= 0x01);
    uint32_t h256[8];
    FillSha256(T, STAGE_SHA256_LOAD, STAGE_SHA256, serP5, h256);
    QSAVE_FAULT(sha_out, h256[0] ^= 1u);
    for (uint32_t r = STAGE_SWAP; r < shape.active_end; ++r)
        for (int w = 0; w < 8; ++w) T[COL_BUS_C + w][r] = Fp(h256[w]);

    // --- Stage 13: Swap + RIPEMD-160(h256) ---
    uint32_t h160[5];
    uint32_t h256_r[8];
    for (int w = 0; w < 8; ++w) h256_r[w] = h256[w];
    QSAVE_FAULT(ripe_in, h256_r[7] ^= 1u);
    FillSwapAndRipemd(T, STAGE_SWAP, STAGE_RIPEMD, h256_r, h160);

    // --- Stages 14 and 15 (P2SH-P2WPKH only): HASH160 of the redeem script ---
    const bool p2sh = pub.source_family == SourceFamily::P2SH_P2WPKH;
    if (p2sh) {
        uint8_t key_hash[20];
        for (int d = 0; d < 5; ++d)
            for (int j = 0; j < 4; ++j) key_hash[4 * d + j] = static_cast<uint8_t>((h160[d] >> (8 * j)) & 0xFF);
        QSAVE_FAULT(redeem_in, key_hash[19] ^= 0x01);
        uint32_t h256b[8];
        FillSha256Redeem(T, STAGE_LOAD2, STAGE_SHA256B, key_hash, h256b);
        QSAVE_FAULT(sha2_out, h256b[0] ^= 1u);
        for (uint32_t r = STAGE_SWAP2; r < shape.active_end; ++r)
            for (int w = 0; w < 8; ++w) T[COL_BUS_C + w][r] = Fp(h256b[w]);
        uint32_t h256b_r[8];
        for (int w = 0; w < 8; ++w) h256b_r[w] = h256b[w];
        QSAVE_FAULT(ripe2_in, h256b_r[7] ^= 1u);
        uint32_t script_hash[5];
        FillSwapAndRipemd(T, STAGE_SWAP2, STAGE_RIPEMD2, h256b_r, script_hash);
    }

    // Compute LogUp multiplicities over all LU_ACTIVE rows.
    auto addMult = [&](uint32_t r) {
        for (uint32_t i = 0; i < U_BYTE_LOOKUPS; ++i) {
            const uint64_t v = T[E_BYTES + i][r].m_val;
            if (v < 256) T[COL_LU_MULT][static_cast<uint32_t>(v)] = T[COL_LU_MULT][static_cast<uint32_t>(v)] + Fp::One();
        }
    };
    addMult(STAGE_MASTER_CHK);
    addMult(STAGE_MASTER_CHK + 1);
    for (uint32_t ms : modn_stages)
        for (uint32_t s = 0; s < 4; ++s) addMult(ms + s);
    for (uint32_t lb : {STAGE_LADDER0, STAGE_LADDER1, STAGE_LADDER2})
        for (uint32_t r = lb; r < lb + LADDER_ROWS; ++r) addMult(r);
    addMult(STAGE_SHA256_LOAD);
    addMult(STAGE_SWAP);
    if (p2sh) {
        addMult(STAGE_LOAD2);
        addMult(STAGE_SWAP2);
    }
    return true;
}

// ============================================================================
// 8. LogUp Auxiliary Trace Builder (K = 26 Fe columns)
// ============================================================================
bool BuildUnifiedAux(const std::vector<std::vector<Fp>>& ctrl,
                     const std::vector<std::vector<Fp>>& main_trace,
                     const Fe& beta,
                     std::vector<std::vector<Fe>>& aux)
{
    // The trace length and the last active row are those of the shape the control columns
    // were built for: the row on which LU_FINAL is set closes the running sum.
    const uint32_t n_rows = static_cast<uint32_t>(ctrl[CL::LU_FINAL].size());
    uint32_t active_end = n_rows;
    for (uint32_t r = 0; r < n_rows; ++r) if (!ctrl[CL::LU_FINAL][r].IsZero()) { active_end = r; break; }
    if (active_end >= n_rows || main_trace.size() != U_W || main_trace[0].size() != n_rows) return false;
    aux.assign(U_K, std::vector<Fe>(n_rows, Fe::Zero()));
    Fe running = Fe::Zero();
    for (uint32_t r = 0; r < active_end; ++r) {
        aux[25][r] = running;
        Fe row_sum = Fe::Zero();
        if (!ctrl[CL::LU_ACTIVE][r].IsZero()) {
            for (uint32_t p = 0; p < 24; ++p) {
                const Fe d0 = beta - B2(main_trace[E_BYTES + 2 * p][r]);
                const Fe d1 = beta - B2(main_trace[E_BYTES + 2 * p + 1][r]);
                const Fe prod = d0 * d1;
                if (prod.IsZero()) return false;
                const Fe h = (d0 + d1) * prod.Inv();
                aux[p][r] = h;
                row_sum = row_sum + h;
            }
        }
        if (!ctrl[CL::LU_TAB][r].IsZero()) {
            const Fe dt = beta - B2(ctrl[CL::LU_VAL][r]);
            if (dt.IsZero()) return false;
            const Fe ht = B2(main_trace[COL_LU_MULT][r]) * dt.Inv();
            aux[24][r] = ht;
            row_sum = row_sum - ht;
        }
        running = running + row_sum;
    }
    aux[25][active_end] = running;
    return true;
}

// ============================================================================
// 9. Unified Constraint Composition Evaluator (templated over Fp / Fe, deg <= 4)
// ============================================================================
template <typename F, typename Emit>
void EmitAllUnifiedConstraints(const F* cur, const F* nxt,
                               const F* acur, const F* anxt,
                               const F* C, const F& beta,
                               const Fp pub_cx[4], const Fp pub_h160[U_NTGT],
                               Emit&& emit)
{
    const auto& ST = SECP();
    const detail::Pow2Tab& pw = detail::P2();
    const F one = detail::FromFp(Fp::One(), static_cast<F*>(nullptr));
    const Fp p8(256), p16(65536), p24(16777216), two32 = pw.v[32];

    // --- 1. LogUp 8-bit Range Checks (deg <= 4) ---
    {
        const F& lu_act = C[CL::LU_ACTIVE];
        const F not_act = C[CL::LU_STEP] * (one - lu_act);
        F sum_h{};
        for (uint32_t p = 0; p < 24; ++p) {
            const F d0 = beta - cur[E_BYTES + 2 * p];
            const F d1 = beta - cur[E_BYTES + 2 * p + 1];
            emit(lu_act * (acur[p] * d0 * d1 - (d0 + d1)));
            emit(not_act * acur[p]);
            sum_h = sum_h + acur[p];
        }
        emit(C[CL::LU_TAB] * (acur[24] * (beta - C[CL::LU_VAL]) - cur[COL_LU_MULT]));
        emit(C[CL::LU_STEP] * (anxt[25] - acur[25] - sum_h + C[CL::LU_TAB] * acur[24]));
        emit(C[CL::LU_INIT] * acur[25]);
        emit(C[CL::LU_FINAL] * acur[25]);
    }

    // --- 2. Persistent Bus Holds (deg 2) ---
    for (uint32_t i = 0; i < 16; ++i) emit(C[CL::HOLD_SEED] * (nxt[COL_BUS_SEED + i] - cur[COL_BUS_SEED + i]));
    for (uint32_t i = 0; i < 16; ++i) emit(C[CL::HOLD_K] * (nxt[COL_BUS_K + i] - cur[COL_BUS_K + i]));
    for (uint32_t i = 0; i < 16; ++i) emit(C[CL::HOLD_C] * (nxt[COL_BUS_C + i] - cur[COL_BUS_C + i]));
    emit(C[CL::HOLD_SERP] * (nxt[COL_BUS_SERP_PAR] - cur[COL_BUS_SERP_PAR]));
    for (uint32_t i = 0; i < 16; ++i) emit(C[CL::HOLD_SERP] * (nxt[COL_BUS_SERP_X + i] - cur[COL_BUS_SERP_X + i]));

    // --- 3. Band P: Poseidon Cx ---
    detail::EmitPoseidonRow(cur, nxt, C[CL::P_FULL], C[CL::P_PART], &C[CL::P_RC],
                            P_ST, P_Y, P_Z, P_W, emit);
    for (int i = 0; i < 4; ++i)
        emit(C[CL::P_OUT] * (cur[P_ST + i] - detail::FromFp(pub_cx[i], static_cast<F*>(nullptr))));

    // --- 4. Band H: SHA-512 & HMAC bindings ---
    detail::EmitSha512Row(cur, nxt, H_IS, H_OS, H_W, H_T2, H_S0, H_CARRY, H_HIN, H_INNER, H_BITS,
                          C[CL::H_E], C[CL::H_O], C[CL::H_SCHEDE], C[CL::H_SCHED], C[CL::H_NL], C[CL::H_FF],
                          C[CL::H_KLO], C[CL::H_KHI], emit);
    for (int i = 0; i < 8; ++i) {
        const F iv_lo = detail::FromFp(Fp(detail::SHA512_IV[i] & 0xFFFFFFFFULL), static_cast<F*>(nullptr));
        const F iv_hi = detail::FromFp(Fp(detail::SHA512_IV[i] >> 32), static_cast<F*>(nullptr));
        emit(C[CL::H_INIT_IV] * (cur[H_IS + 2 * i] - iv_lo));
        emit(C[CL::H_INIT_IV] * (cur[H_IS + 2 * i + 1] - iv_hi));
        emit(C[CL::H_INIT_IV] * (cur[H_HIN + 2 * i] - iv_lo));
        emit(C[CL::H_INIT_IV] * (cur[H_HIN + 2 * i + 1] - iv_hi));
    }
    for (int i = 0; i < 16; ++i) {
        emit(C[CL::H_CHAIN_BLK] * (nxt[H_IS + i] - cur[H_OS + i]));
        emit(C[CL::H_CHAIN_BLK] * (nxt[H_HIN + i] - cur[H_OS + i]));
        emit(C[CL::H_SAVE_INNER] * (nxt[H_INNER + i] - cur[H_OS + i]));
        // The inner hash is saved by the line above on the feed-forward row
        // of block 1, held by the round rows of block 2, and read as the message of block 3.
        // The feed-forward row of block 2 is no round row, so without a hold nothing would carry the sixteen
        // cells across it and the outer hash would run on a value of the prover's choice. The
        // chaining selector is set on exactly that row (and on the feed-forward row of block
        // 0, where the cells hold nothing yet and the hold is harmless).
        emit(C[CL::H_CHAIN_BLK] * (nxt[H_INNER + i] - cur[H_INNER + i]));
    }
    emit(C[CL::H_WPUB] * (cur[H_W + 0] - C[CL::H_WLO]));
    emit(C[CL::H_WPUB] * (cur[H_W + 1] - C[CL::H_WHI]));
    for (int t = 0; t < 8; ++t) {
        emit(C[CL::H_WSEED + t] * (cur[H_W + 0] - cur[COL_BUS_SEED + 2 * t + 1]));
        emit(C[CL::H_WSEED + t] * (cur[H_W + 1] - cur[COL_BUS_SEED + 2 * t + 0]));
        emit(C[CL::H_WINNER + t] * (cur[H_W + 0] - cur[H_INNER + 2 * t + 0]));
        emit(C[CL::H_WINNER + t] * (cur[H_W + 1] - cur[H_INNER + 2 * t + 1]));
    }
    {
        auto b3 = [&](uint32_t i) -> const F& { return cur[H_BITS + 3 * 64 + i]; };
        F raw_lo{}, raw_hi{}, ip_lo{}, ip_hi{}, op_lo{}, op_hi{};
        for (uint32_t j = 0; j < 32; ++j) {
            const bool ip_flip = ((0x36u >> (j % 8)) & 1u) != 0;
            const bool op_flip = ((0x5cu >> (j % 8)) & 1u) != 0;
            const F& b0 = b3(j), &b1 = b3(32 + j);
            raw_lo = raw_lo + detail::MulF(b0, pw.v[j]);
            raw_hi = raw_hi + detail::MulF(b1, pw.v[j]);
            ip_lo = ip_lo + detail::MulF(ip_flip ? (one - b0) : b0, pw.v[j]);
            ip_hi = ip_hi + detail::MulF(ip_flip ? (one - b1) : b1, pw.v[j]);
            op_lo = op_lo + detail::MulF(op_flip ? (one - b0) : b0, pw.v[j]);
            op_hi = op_hi + detail::MulF(op_flip ? (one - b1) : b1, pw.v[j]);
        }
        for (int t = 0; t < 8; ++t) {
            emit(C[CL::H_KEY_C + t] * (cur[COL_BUS_C + 2 * t] - raw_lo));
            emit(C[CL::H_KEY_C + t] * (cur[COL_BUS_C + 2 * t + 1] - raw_hi));
        }
        emit(C[CL::H_WXOR_IPAD] * (cur[H_W + 0] - ip_lo));
        emit(C[CL::H_WXOR_IPAD] * (cur[H_W + 1] - ip_hi));
        emit(C[CL::H_WXOR_OPAD] * (cur[H_W + 0] - op_lo));
        emit(C[CL::H_WXOR_OPAD] * (cur[H_W + 1] - op_hi));

        const F sel_ckd = C[CL::H_CKD_HARD] + C[CL::H_CKD_NORM];
        emit(sel_ckd * (cur[H_W + 0] - raw_lo));
        emit(sel_ckd * (cur[H_W + 1] - raw_hi));
        auto sliceBits = [&](uint32_t lo_bit, uint32_t nb) -> F {
            F acc{};
            for (uint32_t k = 0; k < nb; ++k) acc = acc + detail::MulF(b3(lo_bit + k), pw.v[k]);
            return acc;
        };
        const F hi8 = sliceBits(56, 8);
        const F lo8 = sliceBits(0, 8);
        const F mid_a = sliceBits(40, 16), mid_b = sliceBits(24, 16), mid_c = sliceBits(8, 16);
        auto srcLimb = [&](int idx) -> F {
            return C[CL::H_CKD_HARD] * cur[COL_BUS_K + idx] + C[CL::H_CKD_NORM] * cur[COL_BUS_SERP_X + idx];
        };
        const F exp_pfx = C[CL::H_CKD_NORM] * (detail::FromFp(Fp(2), static_cast<F*>(nullptr)) + cur[COL_BUS_SERP_PAR]);
        emit(C[CL::H_CKD_T + 0] * (hi8 - exp_pfx));
        emit(C[CL::H_CKD_T + 0] * (C[CL::H_CKD_HARD] * (mid_a - cur[COL_BUS_K + 15]) + C[CL::H_CKD_NORM] * (mid_a - cur[COL_BUS_SERP_X + 15])));
        emit(C[CL::H_CKD_T + 0] * (C[CL::H_CKD_HARD] * (mid_b - cur[COL_BUS_K + 14]) + C[CL::H_CKD_NORM] * (mid_b - cur[COL_BUS_SERP_X + 14])));
        emit(C[CL::H_CKD_T + 0] * (C[CL::H_CKD_HARD] * (mid_c - cur[COL_BUS_K + 13]) + C[CL::H_CKD_NORM] * (mid_c - cur[COL_BUS_SERP_X + 13])));
        emit(C[CL::H_CKD_T + 0] * (cur[H_CARRY + 19] - lo8));
        for (int t = 1; t <= 3; ++t) {
            const int top = 16 - 4 * t;
            const F bridged = detail::MulF(cur[H_CARRY + 18], p8) + hi8;
            emit(C[CL::H_CKD_T + t] * (bridged - srcLimb(top)));
            emit(C[CL::H_CKD_T + t] * (mid_a - srcLimb(top - 1)));
            emit(C[CL::H_CKD_T + t] * (mid_b - srcLimb(top - 2)));
            emit(C[CL::H_CKD_T + t] * (mid_c - srcLimb(top - 3)));
            emit(C[CL::H_CKD_T + t] * (cur[H_CARRY + 19] - lo8));
        }
        emit(C[CL::H_CKD_T + 4] * (detail::MulF(cur[H_CARRY + 18], p8) + hi8 - srcLimb(0)));
        emit(C[CL::H_CKD_T + 4] * (sliceBits(24, 32) - C[CL::H_CKD_IDX]));
        emit(C[CL::H_CKD_T + 4] * (sliceBits(16, 8) - detail::FromFp(Fp(0x80), static_cast<F*>(nullptr))));
        emit(C[CL::H_CKD_T + 4] * sliceBits(0, 16));
        emit(C[CL::H_CKD_HOLD_E] * (nxt[H_CARRY + 19] - cur[H_CARRY + 19]));
        emit(C[CL::H_CKD_HOLD_O] * (nxt[H_CARRY + 18] - cur[H_CARRY + 19]));

        // A seed word is loaded as W[t]
        // of a message block from two limbs on BUS_SEED. The schedule decomposes W[1..15] of
        // every block into bits sixteen rounds later and never decomposes W[0], so the two
        // limbs of seed word 0 would be fixed only up to a carry moved between them. Bank 3 is
        // free on the rows where a seed word is loaded (the schedule uses it from round 16),
        // so every seed word is written there and each limb is tied to its 32 bits: a seed
        // has one encoding on the bus.
        F sel_wseed{};
        for (int t = 0; t < 8; ++t) sel_wseed = sel_wseed + C[CL::H_WSEED + t];
        emit(sel_wseed * (cur[H_W + 0] - raw_lo));
        emit(sel_wseed * (cur[H_W + 1] - raw_hi));
    }
    for (int i = 0; i < 16; ++i) emit(C[CL::H_OUT_QD4] * (nxt[COL_BUS_C + i] - cur[H_OS + i]));
    for (int w = 0; w < 4; ++w) {
        emit(C[CL::H_OUT_POS] * (nxt[P_ST + 2 * w + 0] - cur[H_OS + 2 * w + 1]));
        emit(C[CL::H_OUT_POS] * (nxt[P_ST + 2 * w + 1] - cur[H_OS + 2 * w + 0]));
    }
    for (int j = 8; j < 11; ++j) emit(C[CL::H_OUT_POS] * nxt[P_ST + j]);
    emit(C[CL::H_OUT_POS] * (nxt[P_ST + 11] - detail::FromFp(Fp(8), static_cast<F*>(nullptr))));

    for (int i = 0; i < 8; ++i) {
        emit(C[CL::H_OUT_MASTER] * (nxt[COL_BUS_C + i] - cur[H_OS + 8 + i]));
        emit(C[CL::H_OUT_MODN] * (nxt[COL_BUS_C + i] - cur[H_OS + 8 + i]));
    }
    for (int w = 0; w < 4; ++w) {
        const F hi_m = nxt[E_BANK_BASE + 1 * 16 + (14 - 4 * w)] + detail::MulF(nxt[E_BANK_BASE + 1 * 16 + (15 - 4 * w)], p16);
        const F lo_m = nxt[E_BANK_BASE + 1 * 16 + (12 - 4 * w)] + detail::MulF(nxt[E_BANK_BASE + 1 * 16 + (13 - 4 * w)], p16);
        emit(C[CL::H_OUT_MASTER] * (hi_m - cur[H_OS + 2 * w + 1]));
        emit(C[CL::H_OUT_MASTER] * (lo_m - cur[H_OS + 2 * w + 0]));
        const F hi_c = nxt[E_BANK_BASE + 0 * 16 + (14 - 4 * w)] + detail::MulF(nxt[E_BANK_BASE + 0 * 16 + (15 - 4 * w)], p16);
        const F lo_c = nxt[E_BANK_BASE + 0 * 16 + (12 - 4 * w)] + detail::MulF(nxt[E_BANK_BASE + 0 * 16 + (13 - 4 * w)], p16);
        emit(C[CL::H_OUT_MODN] * (hi_c - cur[H_OS + 2 * w + 1]));
        emit(C[CL::H_OUT_MODN] * (lo_c - cur[H_OS + 2 * w + 0]));
    }

    // --- 5. Band M: Mod-n CKD + Master k0 validation ---
    {
        const F& mr0 = C[CL::M_R0];
        const F& mr1 = C[CL::M_R1];
        const F& mr2 = C[CL::M_R2];
        const F& mr3 = C[CL::M_R3];
        const F two = detail::FromFp(Fp(2), static_cast<F*>(nullptr));
        emit(mr0 * cur[E_BIT] * (cur[E_BIT] - one));
        for (int l = 0; l < 16; ++l) {
            emit(mr0 * (cur[E_BANK_BASE + l] - (cur[E_BYTES + 2 * l] + detail::MulF(cur[E_BYTES + 2 * l + 1], p8))));
            const F cm1 = (l > 0) ? (cur[E_BYTES + 32 + l - 1] - two) : F{};
            const F cl = (l < 15) ? (cur[E_BYTES + 32 + l] - two) : F{};
            const F eq = cur[E_BANK_BASE + l] + cur[COL_BUS_K + l] - cur[E_BANK_BASE + 16 + l] -
                         detail::MulF(cur[E_BIT], Fp(static_cast<uint64_t>(ST.n_limbs[l]))) + cm1 - detail::MulF(cl, p16);
            emit(mr0 * eq);
            emit(mr0 * (nxt[E_BANK_BASE + l] - cur[E_BANK_BASE + l]));
            emit(mr0 * (nxt[E_BANK_BASE + 16 + l] - cur[E_BANK_BASE + 16 + l]));
        }
        F ksum{};
        for (int l = 0; l < 16; ++l) {
            emit(mr1 * (cur[E_BANK_BASE + 16 + l] - (cur[E_BYTES + 2 * l] + detail::MulF(cur[E_BYTES + 2 * l + 1], p8))));
            ksum = ksum + cur[E_BANK_BASE + 16 + l];
            emit(mr1 * (nxt[E_BANK_BASE + l] - cur[E_BANK_BASE + l]));
            emit(mr1 * (nxt[E_BANK_BASE + 16 + l] - cur[E_BANK_BASE + 16 + l]));
        }
        emit(mr1 * (ksum * cur[E_Q + 0] - one));
        for (int l = 0; l < 16; ++l) {
            const F dl = cur[E_BYTES + 2 * l] + detail::MulF(cur[E_BYTES + 2 * l + 1], p8);
            const F cm1 = (l > 0) ? cur[E_C + l - 1] : F{};
            const F cl = (l < 15) ? cur[E_C + l] : F{};
            if (l < 15) emit(mr2 * cur[E_C + l] * (cur[E_C + l] - one));
            emit(mr2 * (cur[E_BANK_BASE + l] + detail::FromFp(Fp(COMP_N[l]), static_cast<F*>(nullptr)) + cm1 - dl - detail::MulF(cl, p16)));
            emit(mr2 * (nxt[E_BANK_BASE + 16 + l] - cur[E_BANK_BASE + 16 + l]));
        }
        for (int l = 0; l < 16; ++l) {
            const F dl = cur[E_BYTES + 2 * l] + detail::MulF(cur[E_BYTES + 2 * l + 1], p8);
            const F cm1 = (l > 0) ? cur[E_C + l - 1] : F{};
            const F cl = (l < 15) ? cur[E_C + l] : F{};
            if (l < 15) emit(mr3 * cur[E_C + l] * (cur[E_C + l] - one));
            emit(mr3 * (cur[E_BANK_BASE + 16 + l] + detail::FromFp(Fp(COMP_N[l]), static_cast<F*>(nullptr)) + cm1 - dl - detail::MulF(cl, p16)));
            emit(mr3 * (nxt[COL_BUS_K + l] - cur[E_BANK_BASE + 16 + l]));
        }
    }

    // --- 6. Band E: Fixed-base 1-bit Alg-7 k*G ladders ---
    detail::EmitAlg7Row(cur, nxt, E_BANK_BASE, E_BIT, E_SBL, E_Q, E_C, E_BYTES,
                        &C[CL::E_CH], &C[CL::E_RO], C[CL::E_BF], C[CL::E_BQ], C[CL::E_BC0], C[CL::E_BC1],
                        C[CL::E_BIT_INIT], C[CL::E_STEP_NEXT], C[CL::E_HOLD],
                        &C[CL::E_GX], &C[CL::E_GY], &C[CL::E_SBLW], ST.p_limbs, ST.ofsp, emit);
    for (int l = 0; l < 16; ++l) {
        emit(C[CL::E_L_INIT] * cur[E_BANK_BASE + 0 * 16 + l]);
        emit(C[CL::E_L_INIT] * (cur[E_BANK_BASE + 1 * 16 + l] - (l == 0 ? one : F{})));
        emit(C[CL::E_L_INIT] * cur[E_BANK_BASE + 2 * 16 + l]);
        emit(C[CL::E_L_INIT] * cur[E_SBL + l]);
        emit(C[CL::E_CHK_SBL] * (cur[E_SBL + l] - cur[COL_BUS_K + l]));
    }
    for (int l = 0; l < 16; ++l) {
        const F dl = cur[E_BYTES + 2 * l] + detail::MulF(cur[E_BYTES + 2 * l + 1], p8);
        const F cm1 = (l > 0) ? cur[E_C + l - 1] : F{};
        const F cl = (l < 15) ? cur[E_C + l] : F{};
        if (l < 15) {
            emit(C[CL::E_CANON_X] * cur[E_C + l] * (cur[E_C + l] - one));
            emit(C[CL::E_CANON_Y] * cur[E_C + l] * (cur[E_C + l] - one));
        }
        const F cp = detail::FromFp(Fp(COMP_P[l]), static_cast<F*>(nullptr));
        emit(C[CL::E_CANON_X] * (cur[E_BANK_BASE + 7 * 16 + l] + cp + cm1 - dl - detail::MulF(cl, p16)));
        emit(C[CL::E_CANON_X] * (nxt[E_BANK_BASE + 7 * 16 + l] - cur[E_BANK_BASE + 7 * 16 + l]));
        emit(C[CL::E_CANON_X] * (nxt[E_BANK_BASE + 8 * 16 + l] - cur[E_BANK_BASE + 8 * 16 + l]));
        emit(C[CL::E_CANON_Y] * (cur[E_BANK_BASE + 8 * 16 + l] + cp + cm1 - dl - detail::MulF(cl, p16)));
        emit(C[CL::E_CANON_Y] * (nxt[COL_BUS_SERP_X + l] - cur[E_BANK_BASE + 7 * 16 + l]));
    }
    emit(C[CL::E_CANON_Y] * cur[E_BIT] * (cur[E_BIT] - one));
    emit(C[CL::E_CANON_Y] * (cur[E_BANK_BASE + 8 * 16 + 0] - detail::MulF(cur[E_BYTES + 32] + detail::MulF(cur[E_BYTES + 33], p8), Fp(2)) - cur[E_BIT]));
    emit(C[CL::E_CANON_Y] * (cur[E_BYTES + 34] - detail::MulF(cur[E_BYTES + 33], Fp(2))));
    emit(C[CL::E_CANON_Y] * (nxt[COL_BUS_SERP_PAR] - cur[E_BIT]));

    // --- 7. Band S: SHA-256(serP_5) ---
    for (int i = 0; i < 16; ++i) {
        emit(C[CL::S_LOAD] * (cur[COL_BUS_SERP_X + (15 - i)] - (detail::MulF(cur[E_BYTES + 2 * i], p8) + cur[E_BYTES + 2 * i + 1])));
    }
    {
        const F pfx = detail::FromFp(Fp(2), static_cast<F*>(nullptr)) + cur[COL_BUS_SERP_PAR];
        emit(C[CL::S_LOAD] * (nxt[S_OUT + 0] - (detail::MulF(pfx, p24) + detail::MulF(cur[E_BYTES + 0], p16) + detail::MulF(cur[E_BYTES + 1], p8) + cur[E_BYTES + 2])));
        for (int w = 1; w <= 7; ++w) {
            const uint32_t o = static_cast<uint32_t>(4 * w - 1);
            const F ww = detail::MulF(cur[E_BYTES + o], p24) + detail::MulF(cur[E_BYTES + o + 1], p16) +
                         detail::MulF(cur[E_BYTES + o + 2], p8) + cur[E_BYTES + o + 3];
            emit(C[CL::S_LOAD] * (nxt[S_OUT + w] - ww));
        }
        emit(C[CL::S_LOAD] * (nxt[S_FFC + 0] - (detail::MulF(cur[E_BYTES + 31], p24) + detail::FromFp(Fp(0x00800000ULL), static_cast<F*>(nullptr)))));
    }
    detail::EmitSha256Row(cur + S_BASE, nxt + S_BASE, C[CL::S_K],
                          cur[S_WSR + 0], cur[S_WSR + 2], cur[S_WSR + 7], cur[S_WSR + 15], cur[S_WSR + 16],
                          C[CL::S_ACT], C[CL::S_SCHED], C[CL::S_NL], emit);
    for (int j = 1; j < 17; ++j) emit(C[CL::S_NL] * (nxt[S_WSR + j] - cur[S_WSR + j - 1]));
    for (int i = 0; i < 8; ++i) {
        emit(C[CL::S_INIT] * (cur[S_BASE + i] - detail::FromFp(Fp(U_SHA256_IV[i]), static_cast<F*>(nullptr))));
        emit(C[CL::S_HOLD_W] * (nxt[S_OUT + i] - cur[S_OUT + i]));
        emit(C[CL::S_WFROM + i] * (cur[S_WSR + 0] - cur[S_OUT + i]));
    }
    emit(C[CL::S_HOLD_W] * (nxt[S_FFC + 0] - cur[S_FFC + 0]));
    emit(C[CL::S_WFROM + 8] * (cur[S_WSR + 0] - cur[S_FFC + 0]));
    emit(C[CL::S_WPUB] * (cur[S_WSR + 0] - C[CL::S_WVAL]));
    for (int i = 0; i < 8; ++i) {
        emit(C[CL::S_LAST] * cur[S_FFC + i] * (cur[S_FFC + i] - one));
        emit(C[CL::S_LAST] * (detail::FromFp(Fp(U_SHA256_IV[i]), static_cast<F*>(nullptr)) + cur[S_BASE + 8 + i] -
                              cur[S_OUT + i] - detail::MulF(cur[S_FFC + i], two32)));
        emit(C[CL::S_LAST] * (nxt[COL_BUS_C + i] - cur[S_OUT + i]));
    }

    // --- 8. Band R: BE->LE swap + RIPEMD-160(h256) -> HASH160 ---
    for (int w = 0; w < 8; ++w) {
        const F be = detail::MulF(cur[E_BYTES + 4 * w], p24) + detail::MulF(cur[E_BYTES + 4 * w + 1], p16) +
                     detail::MulF(cur[E_BYTES + 4 * w + 2], p8) + cur[E_BYTES + 4 * w + 3];
        const F le = cur[E_BYTES + 4 * w] + detail::MulF(cur[E_BYTES + 4 * w + 1], p8) +
                     detail::MulF(cur[E_BYTES + 4 * w + 2], p16) + detail::MulF(cur[E_BYTES + 4 * w + 3], p24);
        emit(C[CL::R_SWAP] * (cur[COL_BUS_C + w] - be));
        emit(C[CL::R_SWAP] * (nxt[R_BASE + 270 + w] - le));
    }
    emit(C[CL::R_SWAP] * (nxt[R_BASE + 278] - detail::FromFp(Fp(0x80), static_cast<F*>(nullptr))));
    for (int w = 9; w < 14; ++w) emit(C[CL::R_SWAP] * nxt[R_BASE + 270 + w]);
    emit(C[CL::R_SWAP] * (nxt[R_BASE + 284] - detail::FromFp(Fp(256), static_cast<F*>(nullptr))));
    emit(C[CL::R_SWAP] * nxt[R_BASE + 285]);
    for (int w = 0; w < 5; ++w) {
        const F iv = detail::FromFp(Fp(U_RIPE_IV[w]), static_cast<F*>(nullptr));
        emit(C[CL::R_SWAP] * (nxt[R_BASE + w] - iv));
        emit(C[CL::R_SWAP] * (nxt[R_BASE + 135 + w] - iv));
    }
    detail::EmitRipemd160Row(cur + R_BASE, nxt + R_BASE, C[CL::R_R], C[CL::R_C],
                             C[CL::R_KL], C[CL::R_KR], &C[CL::R_GRP], &C[CL::R_XL], &C[CL::R_XR],
                             &C[CL::R_ROTL], &C[CL::R_ROTR], emit);
    // The public 20 bytes are the RIPEMD-160 output of the row R_PIN marks: the combine row
    // of the one hash (P2WPKH, P2PKH) or of the second (P2SH-P2WPKH). Until round four the
    // selector here was R_C; R_PIN is set on exactly one R_C row of each shape.
    for (int d = 0; d < 5; ++d)
        emit(C[CL::R_PIN] * (cur[R_BASE + 286 + d] - detail::FromFp(pub_h160[d], static_cast<F*>(nullptr))));

    // --- 9. P2SH-P2WPKH: HASH160(pubkey) -> redeem script -> SHA-256 ---
    // The five output words of the first RIPEMD-160 are not public in this shape. Each is
    // tied to four bytes of the next row, which the lookup range-checks there, so each
    // word has one encoding (a value of 2^32 or more has no four-byte form) and the bytes
    // the second hash runs on are the bytes of the first hash.
    for (int d = 0; d < 5; ++d) {
        const F le = nxt[E_BYTES + 4 * d] + detail::MulF(nxt[E_BYTES + 4 * d + 1], p8) +
                     detail::MulF(nxt[E_BYTES + 4 * d + 2], p16) + detail::MulF(nxt[E_BYTES + 4 * d + 3], p24);
        emit(C[CL::R_LINK2] * (cur[R_BASE + 286 + d] - le));
    }
    // Message words 0..5 of the redeem script 0x00 0x14 || h[0..19], then 0x80. Words 6..14
    // are zero and word 15 is the bit length; those are public words of rounds 6..15.
    {
        const F w0 = detail::FromFp(Fp(uint64_t{REDEEM_PREFIX} << 16), static_cast<F*>(nullptr)) +
                     detail::MulF(cur[E_BYTES + 0], p8) + cur[E_BYTES + 1];
        emit(C[CL::S_LOAD2] * (nxt[S_OUT + 0] - w0));
        for (int w = 1; w <= 4; ++w) {
            const uint32_t o = static_cast<uint32_t>(4 * w - 2);
            const F ww = detail::MulF(cur[E_BYTES + o], p24) + detail::MulF(cur[E_BYTES + o + 1], p16) +
                         detail::MulF(cur[E_BYTES + o + 2], p8) + cur[E_BYTES + o + 3];
            emit(C[CL::S_LOAD2] * (nxt[S_OUT + w] - ww));
        }
        const F w5 = detail::MulF(cur[E_BYTES + 18], p24) + detail::MulF(cur[E_BYTES + 19], p16) +
                     detail::FromFp(Fp(0x8000ULL), static_cast<F*>(nullptr));
        emit(C[CL::S_LOAD2] * (nxt[S_OUT + 5] - w5));
    }

    // --- 10. P2TR key path. Emitted for the P2TR shape alone: the constraint list
    // of the other shapes ends above, unchanged. ---
    if (pub_h160[U_TGT_P2TR].IsZero()) return;

    // 10a. x(P), sixteen limbs on the bus (below p, from the ladder read-out), is the 32 bytes
    // of this row, most significant first; the lookup holds each byte in 0..255. The bytes are
    // message words 0..7 of the tweak hash.
    for (int i = 0; i < 16; ++i)
        emit(C[CL::T_XLOAD] * (cur[COL_BUS_SERP_X + (15 - i)] - (detail::MulF(cur[E_BYTES + 2 * i], p8) + cur[E_BYTES + 2 * i + 1])));
    for (int w = 0; w < 8; ++w) {
        const F ww = detail::MulF(cur[E_BYTES + 4 * w], p24) + detail::MulF(cur[E_BYTES + 4 * w + 1], p16) +
                     detail::MulF(cur[E_BYTES + 4 * w + 2], p8) + cur[E_BYTES + 4 * w + 3];
        emit(C[CL::T_XLOAD] * (nxt[S_OUT + w] - ww));
    }
    emit(C[CL::T_XLOAD] * nxt[S_FFC + 0]); // held with the eight words and read by nothing: zero
    // 10b. The tweak hash starts from the TapTweak midstate and adds it back at the end
    // (BIP340 tagged hash: the two tag hashes fill the first block). t goes to BUS_C[0..7].
    for (int i = 0; i < 8; ++i) {
        const F mid = detail::FromFp(Fp(U_TAPTWEAK_MID[i]), static_cast<F*>(nullptr));
        emit(C[CL::T_SINIT] * (cur[S_BASE + i] - mid));
        emit(C[CL::T_SLAST] * cur[S_FFC + i] * (cur[S_FFC + i] - one));
        emit(C[CL::T_SLAST] * (mid + cur[S_BASE + 8 + i] - cur[S_OUT + i] - detail::MulF(cur[S_FFC + i], two32)));
        emit(C[CL::T_SLAST] * (nxt[COL_BUS_C + i] - cur[S_OUT + i]));
    }
    // 10c. The secret the tweak is added to (BIP341 taproot_tweak_seckey): d = k when y(P) is
    // even, d = n - k when it is odd. par is 0 or 1 (ladder read-out). With par = 1 the limb
    // sums k + d equal n with carries 0 or 1 and no carry out of the top limb, so d = n - k
    // exactly; with par = 0 d = k and the carries are zero. The limbs of d are bytes of this
    // row, so d has one encoding.
    {
        const F& tn = C[CL::T_NEG];
        const F& par = cur[COL_BUS_SERP_PAR];
        const F npar = one - par;
        for (int l = 0; l < 16; ++l) {
            const F cm1 = (l > 0) ? cur[E_C + l - 1] : F{};
            const F cl = (l < 15) ? cur[E_C + l] : F{};
            if (l < 15) {
                emit(tn * cur[E_C + l] * (cur[E_C + l] - one));
                emit(tn * npar * cur[E_C + l]);
            }
            const F sum_is_n = cur[COL_BUS_K + l] + nxt[COL_BUS_K + l] + cm1 -
                               detail::FromFp(Fp(static_cast<uint64_t>(ST.n_limbs[l])), static_cast<F*>(nullptr)) - detail::MulF(cl, p16);
            emit(tn * (par * sum_is_n + npar * (nxt[COL_BUS_K + l] - cur[COL_BUS_K + l])));
            emit(tn * (nxt[COL_BUS_K + l] - (cur[E_BYTES + 2 * l] + detail::MulF(cur[E_BYTES + 2 * l + 1], p8))));
        }
    }
    // 10d. The first addend of the tweak addition is t: big-endian 32-bit word w of BUS_C is
    // limbs 15 - 2w (high) and 14 - 2w (low) of the addend, whose limbs are bytes of this row.
    // The rows of the addition then give t < n, q = d + t mod n, q != 0 and q < n.
    for (int w = 0; w < 8; ++w)
        emit(C[CL::T_TFROMC] * (cur[COL_BUS_C + w] - (detail::MulF(cur[E_BANK_BASE + 15 - 2 * w], p16) + cur[E_BANK_BASE + 14 - 2 * w])));
    // 10e. x(Q) is the public output key.
    for (int l = 0; l < 16; ++l)
        emit(C[CL::T_PIN] * (cur[COL_BUS_SERP_X + l] - detail::FromFp(pub_h160[U_TGT_XQ + l], static_cast<F*>(nullptr))));
}

//! Extension field the unified AIR is evaluated over.
using UFe = Fe;

//! Fixed lookup challenge used by the prover's own native check (not a Fiat-Shamir value).
inline UFe NativeCheckBeta() { return UFe(Fp(0x123456789ABCDEFULL), Fp(0xFEDCBA987654321ULL), Fp(0x0F1E2D3C4B5A6978ULL)); }

bool NativeCheckUnifiedTrace(const std::vector<std::vector<Fp>>& ctrl,
                             const std::vector<std::vector<Fp>>& main_trace,
                             const Fp pub_cx[4], const Fp pub_h160[U_NTGT],
                             const Shape& shape, std::string& why)
{
    const Fe beta = NativeCheckBeta();
    std::vector<std::vector<Fe>> aux;
    if (ctrl.size() != shape.num_ctrl || !BuildUnifiedAux(ctrl, main_trace, beta, aux)) {
        why = "native LogUp aux build failed";
        return false;
    }
    std::vector<Fe> cur(U_W), nxt(U_W), acur(U_K), anxt(U_K), c_row(CL::NUM_CTRL_MAX);
    for (uint32_t r = 0; r <= shape.active_end; ++r) {
        const uint32_t rn = (r + 1) & (shape.N - 1);
        for (uint32_t c = 0; c < U_W; ++c) { cur[c] = B2(main_trace[c][r]); nxt[c] = B2(main_trace[c][rn]); }
        for (uint32_t k = 0; k < U_K; ++k) { acur[k] = aux[k][r]; anxt[k] = aux[k][rn]; }
        for (uint32_t j = 0; j < shape.num_ctrl; ++j) c_row[j] = B2(ctrl[j][r]);
        uint32_t idx = 0, bad_idx = 0;
        bool bad = false;
        EmitAllUnifiedConstraints<Fe>(cur.data(), nxt.data(), acur.data(), anxt.data(),
                                       c_row.data(), beta, pub_cx, pub_h160,
                                       [&](const Fe& v) {
                                           if (!bad && !v.IsZero()) { bad = true; bad_idx = idx; }
                                           ++idx;
                                       });
        if (bad) {
            why = "native AIR constraint #" + std::to_string(bad_idx) + " non-zero at row " + std::to_string(r);
            return false;
        }
    }
    return true;
}

//! The prover's secret for the masking randomness: the wallet seed hedged with the
//! caller's fresh entropy. The engine binds it to the proof format, the parameters, the
//! public inputs and the witness (ustark DeriveMaskKey), so this
//! function does not have to list them. If the entropy is weak or repeated the result
//! is still secret (it contains the seed) and the engine's binding still separates
//! every distinct proof; if the entropy is good, every proof is independent of every
//! other, including a proof redone after a fault.
void DeriveMaskSeed(std::span<const uint8_t> wallet_seed64, std::span<const uint8_t> prover_entropy32,
                    const UnifiedSeedPublicInputs& pub, uint8_t out32[32])
{
    CSHA256 h;
    static constexpr char kMaskTag[] = "QSAVE/v2/unified-zk-mask-seed";
    h.Write(reinterpret_cast<const unsigned char*>(kMaskTag), sizeof(kMaskTag) - 1);
    h.Write(wallet_seed64.data(), wallet_seed64.size());
    h.Write(prover_entropy32.data(), prover_entropy32.size());
    h.Write(pub.cx.data(), pub.cx.size());
    h.Write(pub.ppih.data(), pub.ppih.size());
    h.Finalize(out32);
}

//! The public targets of the constraints (see U_NTGT) for a decoded statement.
void FillPublicTargets(const UnifiedSeedPublicInputs& pub, const DecodedPublicContext& ctx, Fp pub_cx[4], Fp tgt[U_NTGT])
{
    for (int i = 0; i < 4; ++i) {
        const bool ok_cx = Fp::Deserialize(pub.cx.data() + i * 8, pub_cx[i]);
        assert(ok_cx);
        (void)ok_cx;
    }
    for (size_t i = 0; i < U_NTGT; ++i) tgt[i] = Fp::Zero();
    if (pub.source_family == SourceFamily::P2TR_KEY_PATH) {
        tgt[U_TGT_P2TR] = Fp::One();
        // x(Q) is 32 bytes, most significant first; limb l is bytes 30 - 2l and 31 - 2l.
        for (int l = 0; l < 16; ++l)
            tgt[U_TGT_XQ + l] = Fp((uint64_t{ctx.output_key_x[30 - 2 * l]} << 8) | uint64_t{ctx.output_key_x[31 - 2 * l]});
        return;
    }
    for (int d = 0; d < 5; ++d) {
        const uint32_t v = uint32_t(ctx.hash160[4 * d]) | (uint32_t(ctx.hash160[4 * d + 1]) << 8) |
                           (uint32_t(ctx.hash160[4 * d + 2]) << 16) | (uint32_t(ctx.hash160[4 * d + 3]) << 24);
        tgt[d] = Fp(v);
    }
}

EngineParams MakeUnifiedEngineParams(SourceFamily family)
{
    EngineParams P;
    P.W = U_W;
    P.K = U_K;
    // 2^16 rows for P2WPKH, P2PKH and P2SH-P2WPKH; 2^17 for P2TR, every other
    // parameter the same (five folds leave a remainder of 128 coefficients instead of 64).
    P.logN = ShapeOf(family).logN;
    P.logB = 7;
    // 30 queries over the cubic field, grinding counted as zero. For the 2^16
    // shapes every Fiat-Shamir round has proven error at most 2^-102.9 and the sum over all
    // rounds is at most 2^-101.6 under the most conservative reading.
    // For the 2^17 P2TR shape the figures are lower, 2^-101.85 and
    // 2^-100.12: 0.12 bits above 100 under the stricter reading.
    // A 31st query does not raise it, because the batching term binds.
    P.q = 30;
    P.grind = 16;
    P.L = 5;
    P.R = U_R;
    return P;
}

AirCallbacks MakeUnifiedAir(const UnifiedSeedPublicInputs& pub,
                            const DecodedPublicContext& ctx
                            QSAVE_TESTONLY_PARAM(bool without_cx_check))
{
    std::array<Fp, 4> pub_cx{};
    std::array<Fp, U_NTGT> pub_h160{};
    FillPublicTargets(pub, ctx, pub_cx.data(), pub_h160.data());

    AirCallbacks air;
    air.num_ctrl = ShapeOf(pub.source_family).num_ctrl;
    air.preamble = BuildPublicPreamble(pub, ctx QSAVE_TESTONLY_ARG(without_cx_check));
    air.build_controls = [pub, ctx QSAVE_TESTONLY_ARG(without_cx_check)](std::vector<std::vector<Fp>>& ctrl_cols) {
        BuildUnifiedControls(pub, ctx QSAVE_TESTONLY_ARG(without_cx_check), ctrl_cols);
    };
    air.eval_controls_at_z = [pub, ctx QSAVE_TESTONLY_ARG(without_cx_check)](const Fe& z, std::vector<Fe>& ctrl_z) {
        return EvalUnifiedControlsAtZ(pub, ctx QSAVE_TESTONLY_ARG(without_cx_check), z, ctrl_z);
    };
    air.build_aux = [pub, ctx QSAVE_TESTONLY_ARG(without_cx_check)](const std::vector<std::vector<Fp>>& main_trace,
                                             const Fe& beta,
                                             std::vector<std::vector<Fe>>& aux_trace) {
        std::vector<std::vector<Fp>> ctrl_cols;
        BuildUnifiedControls(pub, ctx QSAVE_TESTONLY_ARG(without_cx_check), ctrl_cols);
        return BuildUnifiedAux(ctrl_cols, main_trace, beta, aux_trace);
    };
    air.eval_composition = [pub_cx, pub_h160](const Fe* cur, const Fe* nxt,
                                              const Fe* acur, const Fe* anxt,
                                              const Fe* C, const Fe& beta,
                                              const Fe& alpha,
                                              const Fe& /*x*/, const Fe& zh_inv) -> Fe {
        // Horner in the Fiat-Shamir challenge: constraint i of s gets weight alpha^(s-1-i).
        Fe acc = Fe::Zero();
        EmitAllUnifiedConstraints<Fe>(cur, nxt, acur, anxt, C, beta, pub_cx.data(), pub_h160.data(),
                                       [&](const Fe& v) { acc = acc * alpha + v; });
        return acc * zh_inv;
    };
    return air;
}

} // namespace

#ifndef QSAVE_SEEDPROOF_DISHONEST_PROVER

// ============================================================================
// Public Helpers
// ============================================================================
bool BuildUnifiedPublicInputs(std::span<const uint8_t> wallet_seed64,
                              std::span<const uint8_t> qd4_header_core16,
                              uint32_t leaf_index,
                              uint64_t spent_amount,
                              std::span<const uint8_t> ppih32,
                              UnifiedSeedPublicInputs& pub_out)
{
    if (wallet_seed64.size() != 64 || qd4_header_core16.size() != 16 || ppih32.size() != 32) return false;
    pub_out = UnifiedSeedPublicInputs{};
    std::memcpy(pub_out.qd4_header_core.data(), qd4_header_core16.data(), 16);
    pub_out.leaf_index = leaf_index;
    pub_out.spent_amount = spent_amount;
    std::memcpy(pub_out.ppih.data(), ppih32.data(), 32);

    // The source family is the one the record's locator names (QD4 record format); the
    // path and the script shape follow from it.
    qd4recon::HdLocator loc{};
    if (!qd4recon::ParseHdLocator(qd4_header_core16, loc)) return false;
    if (loc.source_family == static_cast<uint8_t>(SourceFamily::P2WPKH)) pub_out.source_family = SourceFamily::P2WPKH;
    else if (loc.source_family == static_cast<uint8_t>(SourceFamily::P2PKH)) pub_out.source_family = SourceFamily::P2PKH;
    else if (loc.source_family == static_cast<uint8_t>(SourceFamily::P2SH_P2WPKH)) pub_out.source_family = SourceFamily::P2SH_P2WPKH;
    else if (loc.source_family == static_cast<uint8_t>(SourceFamily::P2TR_KEY_PATH)) pub_out.source_family = SourceFamily::P2TR_KEY_PATH;
    else return false;
    std::vector<uint32_t> raw_path;
    if (!qd4recon::HeaderCoreToBip32Path(qd4_header_core16, raw_path) || raw_path.size() != 5) return false;
    if (qd4_header_core16[4] == 0x42) {
        if (leaf_index >= 64) return false;
        if (loc.item_index >= UNIFIED_BATCH_ITEM_INDEX_LIMIT) return false;
        raw_path[4] = loc.item_index * 64 + leaf_index;
    } else if (leaf_index != 0) {
        return false;
    }

    std::vector<PathElement> pe(5);
    for (int i = 0; i < 5; ++i) {
        pe[i].hardened = (raw_path[i] & 0x80000000u) != 0;
        pe[i].index = raw_path[i] & 0x7FFFFFFFu;
    }
    Bip32Node leaf{};
    if (!DeriveBip32Path(wallet_seed64, pe, leaf)) return false;
    const auto spk = ScriptPubKeyForPrivate(pub_out.source_family, leaf.private_key);
    memory_cleanse(&leaf, sizeof(leaf));
    if (!spk.has_value()) return false;
    pub_out.spent_script_pub_key = *spk;

    // Reconstruct leaf_context and derive Cx = QD4-POK-v2(authority_secret).
    DecodedPublicContext ctx{};
    std::string why;
    if (!DecodeAndValidatePublicInputs(pub_out, ctx, why)) return false;
    unsigned char auth_secret[32];
    DeriveAuthoritySecret(wallet_seed64, ctx.leaf_context, auth_secret);
    AuthorityCommitment(auth_secret, pub_out.cx.data());
    memory_cleanse(auth_secret, sizeof(auth_secret));
    return true;
}

bool ValidateUnifiedProofEnvelope(std::span<const uint8_t> proof_bytes)
{
    if (proof_bytes.size() < 4 || proof_bytes.size() > UNIFIED_MAX_PROOF_BYTES) return false;
    return std::memcmp(proof_bytes.data(), ustark::USTARK_MAGIC, 4) == 0;
}

bool ValidateUnifiedProofEnvelopeFor(SourceFamily family, std::span<const uint8_t> proof_bytes)
{
    if (proof_bytes.size() < 4 || proof_bytes.size() > UnifiedMaxProofBytes(family)) return false;
    return std::memcmp(proof_bytes.data(), ustark::USTARK_MAGIC, 4) == 0;
}

UnifiedSeedProofResult ProveUnifiedSeedStark(std::span<const uint8_t> wallet_seed64,
                                             const UnifiedSeedPublicInputs& pub,
                                             std::span<const uint8_t> prover_entropy32)
{
    UnifiedSeedProofResult out{};
    if (prover_entropy32.size() != 32) { out.error = "prover entropy must be 32 bytes"; return out; }
    DecodedPublicContext ctx{};
    if (!DecodeAndValidatePublicInputs(pub, ctx, out.error)) return out;

    std::vector<std::vector<Fp>> main_trace;
    if (!BuildUnifiedWitness(wallet_seed64, pub, ctx, main_trace, out.error)) return out;

    // The prover checks its own witness against every constraint before it proves, always.
    {
        std::vector<std::vector<Fp>> ctrl_cols;
        BuildUnifiedControls(pub, ctx QSAVE_TESTONLY_ARG(false), ctrl_cols);
        Fp pub_cx[4];
        Fp pub_h160[U_NTGT];
        FillPublicTargets(pub, ctx, pub_cx, pub_h160);
        if (!NativeCheckUnifiedTrace(ctrl_cols, main_trace, pub_cx, pub_h160, ShapeOf(pub.source_family), out.error)) {
            return out;
        }
    }

    uint8_t rand_seed[32];
    DeriveMaskSeed(wallet_seed64, prover_entropy32, pub, rand_seed);

    const EngineParams P = MakeUnifiedEngineParams(pub.source_family);
    const AirCallbacks air = MakeUnifiedAir(pub, ctx QSAVE_TESTONLY_ARG(false));
    ProveResult pr = ustark::ProveUnified(P, air, std::move(main_trace), rand_seed);
    memory_cleanse(rand_seed, sizeof(rand_seed));

    out.width = P.W;
    out.aux_width = P.K;
    out.rows = static_cast<uint32_t>(P.N());
    out.prove_seconds = pr.prove_seconds;
    if (!pr.ok) {
        out.error = pr.error;
        return out;
    }
    out.proof_bytes = pr.proof.size();
    out.proof = std::move(pr.proof);
    out.ok = true;
    return out;
}

bool VerifyUnifiedSeedStark(std::span<const uint8_t> proof_bytes,
                            const UnifiedSeedPublicInputs& pub,
                            std::string& why_out)
{
    if (!ValidateUnifiedProofEnvelopeFor(pub.source_family, proof_bytes)) {
        why_out = "invalid unified proof envelope or exceeds the size cap";
        return false;
    }
    DecodedPublicContext ctx{};
    if (!DecodeAndValidatePublicInputs(pub, ctx, why_out)) return false;
    const EngineParams P = MakeUnifiedEngineParams(pub.source_family);
    // Always the full statement. The circuit without the Cx check exists
    // for the tests only and is reached through the test-only interface.
    const AirCallbacks air = MakeUnifiedAir(pub, ctx QSAVE_TESTONLY_ARG(false));
    return ustark::VerifyUnified(P, air, proof_bytes, why_out);
}

#else // QSAVE_SEEDPROOF_DISHONEST_PROVER

// ============================================================================
// TEST-ONLY dishonest prover (declared in src/test/qsave_seedproof_dishonest_prover.h).
// Compiled only into the test binary; see the note at QSAVE_FAULT above.
// ============================================================================
namespace testonly {

ForgeLayout GetForgeLayout()
{
    ForgeLayout L{};
    L.N = U_N; L.R = U_R; L.W = U_W; L.K = U_K;
    L.n_p2tr = U_N_P2TR; L.row_active_end_p2tr = ROW_ACTIVE_END_P2TR;
    L.stage_t_load = STAGE_T_LOAD; L.stage_t_sha = STAGE_T_SHA; L.stage_t_neg = STAGE_T_NEG;
    L.stage_t_modn = STAGE_T_MODN; L.stage_t_ladder = STAGE_T_LADDER; L.stage_t_pin = STAGE_T_PIN;
    for (int l = 0; l < 16; ++l) L.n_limbs[l] = static_cast<uint16_t>(SECP().n_limbs[l]);
    for (int i = 0; i < 8; ++i) L.taptweak_mid[i] = U_TAPTWEAK_MID[i];
    L.col_bus_seed = COL_BUS_SEED; L.col_bus_k = COL_BUS_K; L.col_bus_c = COL_BUS_C;
    L.col_bus_serp_par = COL_BUS_SERP_PAR; L.col_bus_serp_x = COL_BUS_SERP_X; L.col_lu_mult = COL_LU_MULT;
    L.col_bytes = E_BYTES; L.col_bank = E_BANK_BASE; L.col_p_st = P_ST; L.col_r_base = R_BASE;
    L.col_e_bit = E_BIT; L.col_e_c = E_C; L.col_h_bits = H_BITS;
    L.col_h_is = H_IS; L.col_h_os = H_OS; L.col_h_w = H_W; L.col_h_t2 = H_T2; L.col_h_carry = H_CARRY;
    L.col_h_hin = H_HIN; L.col_h_inner = H_INNER;
    L.col_e_sbl = E_SBL; L.col_e_q = E_Q;
    L.col_s_base = S_BASE; L.col_s_wsr = S_WSR; L.col_s_out = S_OUT; L.col_s_ffc = S_FFC;
    L.ctl_h_ff = CL::H_FF; L.ctl_h_wseed = CL::H_WSEED; L.ctl_h_chain_blk = CL::H_CHAIN_BLK;
    L.stage_hmac0 = STAGE_HMAC0; L.stage_hmac1 = STAGE_HMAC1; L.stage_poseidon = STAGE_POSEIDON;
    L.stage_hmac2 = STAGE_HMAC2; L.stage_master_chk = STAGE_MASTER_CHK;
    const uint32_t hs[5] = {STAGE_HMAC3, STAGE_HMAC4, STAGE_HMAC5, STAGE_HMAC6, STAGE_HMAC7};
    const uint32_t ms[5] = {STAGE_MODN0, STAGE_MODN1, STAGE_MODN2, STAGE_MODN3, STAGE_MODN4};
    const uint32_t ls[3] = {STAGE_LADDER0, STAGE_LADDER1, STAGE_LADDER2};
    for (int i = 0; i < 5; ++i) { L.stage_hmac[i] = hs[i]; L.stage_modn[i] = ms[i]; }
    for (int i = 0; i < 3; ++i) L.stage_ladder[i] = ls[i];
    L.stage_sha256_load = STAGE_SHA256_LOAD; L.stage_sha256 = STAGE_SHA256; L.stage_swap = STAGE_SWAP;
    L.stage_ripemd = STAGE_RIPEMD; L.row_active_end = ROW_ACTIVE_END;
    L.stage_load2 = STAGE_LOAD2; L.stage_sha256b = STAGE_SHA256B; L.stage_swap2 = STAGE_SWAP2; L.stage_ripemd2 = STAGE_RIPEMD2;
    L.hmac_rows = HMAC_ROWS; L.ladder_rows = LADDER_ROWS;
    for (int l = 0; l < 16; ++l) { L.comp_n[l] = COMP_N[l]; L.comp_p[l] = COMP_P[l]; }
    return L;
}

bool BuildTrace(std::span<const uint8_t> seed64, const UnifiedSeedPublicInputs& pub,
                const WitnessFaults& faults, Trace& T, std::string& why)
{
    DecodedPublicContext ctx{};
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) return false;
    g_faults = &faults;
    const bool ok = BuildUnifiedWitness(seed64, pub, ctx, T, why);
    g_faults = nullptr;
    return ok;
}

std::vector<std::string> SelectorAudit(const UnifiedSeedPublicInputs& pub)
{
    const Shape SH = ShapeOf(pub.source_family);
    std::vector<std::string> out;
    DecodedPublicContext ctx{};
    std::string why;
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) { out.push_back("public inputs: " + why); return out; }
    std::vector<std::vector<Fp>> ctrl;
    BuildUnifiedControls(pub, ctx QSAVE_TESTONLY_ARG(false), ctrl);
    auto on = [&](uint32_t c, uint32_t r) { return !ctrl[c][r].IsZero(); };
    auto any = [&](std::initializer_list<uint32_t> cs, uint32_t r) {
        for (uint32_t c : cs) if (on(c, r)) return true;
        return false;
    };
    int pins = 0, tpins = 0;
    for (uint32_t r = 0; r < SH.N; ++r) {
        // (a) selectors whose constraints read cur[E_BYTES + i] as a byte.
        const bool reads_bytes = any({CL::M_R0, CL::M_R1, CL::M_R2, CL::M_R3, CL::E_BF, CL::E_BQ, CL::E_BC0,
                                      CL::E_BC1, CL::E_CANON_X, CL::E_CANON_Y, CL::S_LOAD, CL::S_LOAD2, CL::R_SWAP}, r) ||
                                 (SH.p2tr && any({CL::T_XLOAD, CL::T_NEG}, r));
        if (reads_bytes && !on(CL::LU_ACTIVE, r))
            out.push_back("row " + std::to_string(r) + ": E_BYTES read as bytes with the lookup inactive");
        if (on(CL::LU_ACTIVE, r) && !reads_bytes)
            out.push_back("row " + std::to_string(r) + ": lookup active but no constraint reads E_BYTES");
        // (b) row selectors by band (constraints on cur cells of the shared area).
        bool e_chain = false;
        for (uint32_t c = 0; c < 18; ++c) e_chain = e_chain || on(CL::E_CH + c, r);
        for (uint32_t c = 0; c < 3; ++c) e_chain = e_chain || on(CL::E_RO + c, r);
        const int bands =
            int(any({CL::P_FULL, CL::P_PART, CL::P_OUT}, r)) +
            int(any({CL::H_E, CL::H_O, CL::H_FF, CL::H_SCHEDE, CL::H_SCHED, CL::H_NL, CL::H_INIT_IV, CL::H_WPUB,
                     CL::H_WXOR_IPAD, CL::H_WXOR_OPAD, CL::H_CKD_HARD, CL::H_CKD_NORM, CL::H_CKD_HOLD_E,
                     CL::H_CKD_HOLD_O}, r)) +
            int(any({CL::M_R0, CL::M_R1, CL::M_R2, CL::M_R3}, r)) +
            int(e_chain || any({CL::E_BF, CL::E_BQ, CL::E_BC0, CL::E_BC1, CL::E_BIT_INIT, CL::E_STEP_NEXT,
                                CL::E_HOLD, CL::E_L_INIT, CL::E_CHK_SBL, CL::E_CANON_X, CL::E_CANON_Y}, r)) +
            int(any({CL::S_LOAD, CL::S_LOAD2}, r)) +
            int(any({CL::S_ACT, CL::S_SCHED, CL::S_NL, CL::S_INIT, CL::S_LAST, CL::S_HOLD_W, CL::S_WPUB}, r)) +
            int(any({CL::R_SWAP}, r)) +
            int(any({CL::R_R, CL::R_C}, r)) +
            int(SH.p2tr && any({CL::T_XLOAD}, r)) + int(SH.p2tr && any({CL::T_NEG}, r)) + int(SH.p2tr && any({CL::T_PIN}, r));
        if (bands > 1) out.push_back("row " + std::to_string(r) + ": row selectors of " + std::to_string(bands) + " bands set");
        // (c) selectors whose constraints read the SHA-512 bit banks. The cells of the banks
        //     are constrained to 0 or 1 only on rows where H_E, H_O or H_FF is set.
        bool reads_bits = any({CL::H_SCHEDE, CL::H_SCHED, CL::H_WXOR_IPAD, CL::H_WXOR_OPAD, CL::H_CKD_HARD,
                               CL::H_CKD_NORM}, r);
        for (uint32_t t = 0; t < 8; ++t) reads_bits = reads_bits || on(CL::H_KEY_C + t, r) || on(CL::H_WSEED + t, r);
        for (uint32_t t = 0; t < 5; ++t) reads_bits = reads_bits || on(CL::H_CKD_T + t, r);
        if (reads_bits && !any({CL::H_E, CL::H_O, CL::H_FF}, r))
            out.push_back("row " + std::to_string(r) + ": SHA-512 bit banks read on a row where they are not constrained to 0 or 1");
        //     SHA-256: the schedule reads two bit banks; all eight are 0 or 1 where S_ACT is set.
        if (on(CL::S_SCHED, r) && !on(CL::S_ACT, r))
            out.push_back("row " + std::to_string(r) + ": SHA-256 schedule bit banks read with S_ACT off");
        // (d) every message word of every hash block is loaded by exactly one constraint. A
        //     round below 16 with no loader would leave that word to the prover (the
        //     backward-link audit lists W[0] of every round as tied to nothing on the row
        //     before, so a loader on its own rows is what fixes it).
        if (on(CL::H_E, r) && !on(CL::H_SCHEDE, r) && r + 1 < SH.N) {
            int loaders = 0;
            for (uint32_t rr : {r, r + 1}) {
                loaders += int(on(CL::H_WPUB, rr)) + int(on(CL::H_WXOR_IPAD, rr)) + int(on(CL::H_WXOR_OPAD, rr)) +
                           int(on(CL::H_CKD_HARD, rr)) + int(on(CL::H_CKD_NORM, rr));
                for (uint32_t t = 0; t < 8; ++t) loaders += int(on(CL::H_WSEED + t, rr)) + int(on(CL::H_WINNER + t, rr));
            }
            if (loaders != 1)
                out.push_back("row " + std::to_string(r) + ": SHA-512 message word with " + std::to_string(loaders) + " loaders");
        }
        if (on(CL::S_ACT, r) && !on(CL::S_SCHED, r)) {
            int loaders = int(on(CL::S_WPUB, r));
            for (uint32_t t = 0; t < 9; ++t) loaders += int(on(CL::S_WFROM + t, r));
            if (loaders != 1)
                out.push_back("row " + std::to_string(r) + ": SHA-256 message word with " + std::to_string(loaders) + " loaders");
        }
        //     A key word (the bits xor ipad or opad) takes its bits from the chain-code bus, and
        //     a derivation message word from the key or point bus: one source each.
        if (any({CL::H_WXOR_IPAD, CL::H_WXOR_OPAD}, r)) {
            int src = 0;
            for (uint32_t t = 0; t < 8; ++t) src += int(on(CL::H_KEY_C + t, r));
            if (src != 1) out.push_back("row " + std::to_string(r) + ": HMAC key word with " + std::to_string(src) + " sources");
        }
        if (any({CL::H_CKD_HARD, CL::H_CKD_NORM}, r)) {
            int src = 0;
            for (uint32_t t = 0; t < 5; ++t) src += int(on(CL::H_CKD_T + t, r));
            if (src != 1 || (on(CL::H_CKD_HARD, r) && on(CL::H_CKD_NORM, r)))
                out.push_back("row " + std::to_string(r) + ": derivation message word with " + std::to_string(src) + " sources");
        }
        // (e) the hash tail (round four). Every RIPEMD-160 combine row is either the public
        //     output or the key hash of a redeem script, never both and never neither; a
        //     key-hash row is followed by the redeem-script load row, which is range-checked
        //     and followed by the first SHA-256 row.
        if (on(CL::R_C, r) && int(on(CL::R_PIN, r)) + int(on(CL::R_LINK2, r)) != 1)
            out.push_back("row " + std::to_string(r) + ": RIPEMD-160 output is neither pinned nor linked, or both");
        if ((on(CL::R_PIN, r) || on(CL::R_LINK2, r)) && !on(CL::R_C, r))
            out.push_back("row " + std::to_string(r) + ": R_PIN or R_LINK2 on a row that is not a RIPEMD-160 combine row");
        if (r + 2 < SH.N && on(CL::R_LINK2, r) != on(CL::S_LOAD2, r + 1))
            out.push_back("row " + std::to_string(r) + ": R_LINK2 and the redeem-script load row do not follow each other");
        if (r + 1 < SH.N && on(CL::S_LOAD2, r) && !(on(CL::LU_ACTIVE, r) && on(CL::S_INIT, r + 1) && on(CL::S_WFROM + 0, r + 1)))
            out.push_back("row " + std::to_string(r) + ": redeem-script load row without the lookup or without the SHA-256 start after it");
        if (r + 1 < SH.N && on(CL::S_LOAD, r) && !(on(CL::S_INIT, r + 1) && on(CL::S_WFROM + 0, r + 1)))
            out.push_back("row " + std::to_string(r) + ": SHA-256 load row without the SHA-256 start after it");
        if (on(CL::S_INIT, r) && !(r > 0 && (on(CL::S_LOAD, r - 1) || on(CL::S_LOAD2, r - 1))))
            out.push_back("row " + std::to_string(r) + ": SHA-256 start with no load row before it");
        // (f) every SHA-256 block starts from a pinned state and ends in a feed-forward: its
        //     first row carries exactly one start selector and its last exactly one end selector.
        {
            const bool t_sinit = SH.p2tr && on(CL::T_SINIT, r), t_slast = SH.p2tr && on(CL::T_SLAST, r);
            const bool first = on(CL::S_ACT, r) && !(r > 0 && on(CL::S_ACT, r - 1) && on(CL::S_NL, r - 1));
            const bool last = on(CL::S_ACT, r) && !on(CL::S_NL, r);
            if (first != (int(on(CL::S_INIT, r)) + int(t_sinit) == 1) || (on(CL::S_INIT, r) && t_sinit))
                out.push_back("row " + std::to_string(r) + ": SHA-256 block start and start selector do not match");
            if (last != (int(on(CL::S_LAST, r)) + int(t_slast) == 1) || (on(CL::S_LAST, r) && t_slast))
                out.push_back("row " + std::to_string(r) + ": SHA-256 block end and end selector do not match");
        }
        if (SH.p2tr) {
            // (g) the P2TR tail: each new selector on exactly the row its constraints assume.
            if (on(CL::T_XLOAD, r) && !(r + 1 < SH.N && on(CL::LU_ACTIVE, r) && on(CL::T_SINIT, r + 1) && on(CL::S_WFROM + 0, r + 1)))
                out.push_back("row " + std::to_string(r) + ": x(P) load row without the lookup or without the tweak hash start after it");
            if (on(CL::T_SINIT, r) && !(r > 0 && on(CL::T_XLOAD, r - 1)))
                out.push_back("row " + std::to_string(r) + ": tweak hash start with no load row before it");
            if (on(CL::T_SLAST, r) && (on(CL::HOLD_C, r) || !(r + 1 < SH.N && on(CL::T_NEG, r + 1))))
                out.push_back("row " + std::to_string(r) + ": tweak hash end holds BUS_C or is not followed by the even-y row");
            if (on(CL::T_NEG, r) && (on(CL::HOLD_K, r) || !on(CL::LU_ACTIVE, r) || !on(CL::HOLD_SERP, r) || !(r + 1 < SH.N && on(CL::T_TFROMC, r + 1))))
                out.push_back("row " + std::to_string(r) + ": even-y row holds BUS_K, has no lookup, or is not followed by the tweak addition");
            if (on(CL::T_TFROMC, r) && !(on(CL::M_R0, r) && on(CL::HOLD_C, r - 1)))
                out.push_back("row " + std::to_string(r) + ": tweak addend selector off the first mod-n row");
            if (on(CL::M_R0, r) && r >= STAGE_T_LOAD && !on(CL::T_TFROMC, r))
                out.push_back("row " + std::to_string(r) + ": mod-n addition in the P2TR tail whose addend is tied to nothing");
            if (on(CL::T_PIN, r)) ++tpins;
            if (any({CL::S_LOAD, CL::S_LOAD2, CL::S_INIT, CL::S_LAST, CL::R_SWAP, CL::R_R, CL::R_C, CL::R_PIN, CL::R_LINK2}, r))
                out.push_back("row " + std::to_string(r) + ": a selector of the hash tail of the other shapes is set in the P2TR shape");
        }
        if (on(CL::R_PIN, r)) ++pins;
        if (out.size() > 40) break;
    }
    if (SH.p2tr) {
        if (pins != 0 || tpins != 1) out.push_back("P2TR: output key pinned on " + std::to_string(tpins) + " rows (must be 1), HASH160 on " + std::to_string(pins) + " (must be 0)");
    } else if (pins != 1) out.push_back("public HASH160 pinned on " + std::to_string(pins) + " rows (must be 1)");
    return out;
}

void ReadTraceOutputs(const UnifiedSeedPublicInputs& pub, const Trace& T, std::array<uint8_t, 32>& cx, std::array<uint8_t, 20>& h160)
{
    for (int i = 0; i < 4; ++i) T[P_ST + i][STAGE_POSEIDON + 30].Serialize(cx.data() + 8 * i);
    if (pub.source_family == SourceFamily::P2TR_KEY_PATH) { h160.fill(0); return; } // no HASH160 in this shape
    // The public 20 bytes are the output of the second RIPEMD-160 for P2SH-P2WPKH, else of the first.
    const uint32_t row = (pub.source_family == SourceFamily::P2SH_P2WPKH ? STAGE_RIPEMD2 : STAGE_RIPEMD) + 80;
    for (int d = 0; d < 5; ++d) {
        const uint64_t v = T[R_BASE + 286 + d][row].m_val;
        for (int b = 0; b < 4; ++b) h160[4 * d + b] = static_cast<uint8_t>((v >> (8 * b)) & 0xFF);
    }
}

void ReadTraceOutputKey(const Trace& T, std::array<uint8_t, 32>& xq)
{
    for (int l = 0; l < 16; ++l) {
        const uint64_t v = T[COL_BUS_SERP_X + l][STAGE_T_PIN].m_val;
        xq[30 - 2 * l] = static_cast<uint8_t>(v >> 8);
        xq[31 - 2 * l] = static_cast<uint8_t>(v & 0xFF);
    }
}

namespace {
void PublicTargets(const UnifiedSeedPublicInputs& pub, const DecodedPublicContext& ctx, Fp pub_cx[4], Fp pub_h160[U_NTGT])
{
    FillPublicTargets(pub, ctx, pub_cx, pub_h160);
}
} // namespace

std::vector<Violation> ListViolations(const UnifiedSeedPublicInputs& pub, const Trace& T, size_t max)
{
    return ListViolationsAux(pub, T, AuxMutator{}, max);
}

bool BuildAux(const UnifiedSeedPublicInputs& pub, const Trace& T, const ustark::Fe& beta,
              std::vector<std::vector<ustark::Fe>>& aux)
{
    DecodedPublicContext ctx{};
    std::string why;
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) return false;
    std::vector<std::vector<Fp>> ctrl;
    BuildUnifiedControls(pub, ctx QSAVE_TESTONLY_ARG(false), ctrl);
    return BuildUnifiedAux(ctrl, T, beta, aux);
}

std::vector<Violation> ListViolationsAux(const UnifiedSeedPublicInputs& pub, const Trace& T,
                                         const AuxMutator& mutate, size_t max)
{
    const Shape SH = ShapeOf(pub.source_family);
    std::vector<Violation> out;
    DecodedPublicContext ctx{};
    std::string why;
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) { out.push_back({0xFFFFFFFFu, 0xFFFFFFFFu}); return out; }
    std::vector<std::vector<Fp>> ctrl;
    BuildUnifiedControls(pub, ctx QSAVE_TESTONLY_ARG(false), ctrl);
    Fp pub_cx[4], pub_h160[U_NTGT];
    PublicTargets(pub, ctx, pub_cx, pub_h160);
    const UFe beta = NativeCheckBeta();
    std::vector<std::vector<UFe>> aux;
    if (!BuildUnifiedAux(ctrl, T, beta, aux)) { out.push_back({0xFFFFFFFEu, 0xFFFFFFFEu}); return out; }
    if (mutate) mutate(aux, beta);
    std::vector<UFe> cur(U_W), nxt(U_W), acur(U_K), anxt(U_K), c_row(SH.num_ctrl);
    for (uint32_t r = 0; r < SH.N && out.size() < max; ++r) {
        const uint32_t rn = (r + 1) & (SH.N - 1);
        // Rows past the active region have every selector at zero; skip them quickly.
        if (r > SH.active_end) break;
        for (uint32_t c = 0; c < U_W; ++c) { cur[c] = B2(T[c][r]); nxt[c] = B2(T[c][rn]); }
        for (uint32_t k = 0; k < U_K; ++k) { acur[k] = aux[k][r]; anxt[k] = aux[k][rn]; }
        for (uint32_t j = 0; j < SH.num_ctrl; ++j) c_row[j] = B2(ctrl[j][r]);
        uint32_t idx = 0;
        EmitAllUnifiedConstraints<UFe>(cur.data(), nxt.data(), acur.data(), anxt.data(),
                                       c_row.data(), beta, pub_cx, pub_h160,
                                       [&](const UFe& v) {
                                           if (!v.IsZero() && out.size() < max) out.push_back({r, idx});
                                           ++idx;
                                       });
    }
    return out;
}

uint32_t CountConstraints(const UnifiedSeedPublicInputs& pub)
{
    const Shape SH = ShapeOf(pub.source_family);
    DecodedPublicContext ctx{};
    std::string why;
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) return 0;
    Fp pub_cx[4], pub_h160[U_NTGT];
    PublicTargets(pub, ctx, pub_cx, pub_h160);
    std::vector<UFe> cur(U_W), acur(U_K), c_row(SH.num_ctrl);
    uint32_t idx = 0;
    EmitAllUnifiedConstraints<UFe>(cur.data(), cur.data(), acur.data(), acur.data(), c_row.data(),
                                   NativeCheckBeta(), pub_cx, pub_h160, [&](const UFe&) { ++idx; });
    return idx;
}

UnifiedSeedProofResult ProveFromTrace(std::span<const uint8_t> seed64,
                                      const UnifiedSeedPublicInputs& pub, Trace T)
{
    return ProveFromTraceTampered(seed64, pub, std::move(T), AuxMutator{}, 0);
}

UnifiedSeedProofResult ProveFromTraceTampered(std::span<const uint8_t> seed64,
                                              const UnifiedSeedPublicInputs& pub, Trace T,
                                              const AuxMutator& mutate, int fri_mode)
{
    UnifiedSeedProofResult out{};
    DecodedPublicContext ctx{};
    if (!DecodeAndValidatePublicInputs(pub, ctx, out.error)) return out;
    uint8_t rand_seed[32];
    static constexpr uint8_t kNoEntropy[32] = {};
    DeriveMaskSeed(seed64, kNoEntropy, pub, rand_seed);
    const EngineParams P = MakeUnifiedEngineParams(pub.source_family);
    AirCallbacks air = MakeUnifiedAir(pub, ctx QSAVE_TESTONLY_ARG(false));
    if (mutate) {
        const auto honest_aux = air.build_aux;
        air.build_aux = [honest_aux, mutate](const std::vector<std::vector<Fp>>& main_trace, const Fe& beta,
                                             std::vector<std::vector<Fe>>& aux_trace) {
            if (!honest_aux(main_trace, beta, aux_trace)) return false;
            mutate(aux_trace, beta);
            return true;
        };
    }
    ustark::SetFriTamper_TESTONLY(fri_mode);
    ProveResult pr = ustark::ProveUnifiedDishonest_TESTONLY(P, air, std::move(T), rand_seed);
    ustark::SetFriTamper_TESTONLY(0);
    out.width = P.W;
    out.aux_width = P.K;
    out.rows = static_cast<uint32_t>(P.N());
    out.prove_seconds = pr.prove_seconds;
    if (!pr.ok) { out.error = pr.error; return out; }
    out.proof_bytes = pr.proof.size();
    out.proof = std::move(pr.proof);
    out.ok = true;
    return out;
}

namespace {
uint64_t SplitMix(uint64_t& x)
{
    uint64_t z = (x += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}
Fp RandFp(uint64_t& st) { Fp v = Fp(SplitMix(st) >> 1); if (v.IsZero()) v = Fp::One(); return v; }
UFe RandFe(uint64_t& st) { const Fp a = RandFp(st), b = RandFp(st), c = RandFp(st); return UFe(a, b, c); }
} // namespace

//! Set by the audits below for the shape they run on: the stage and band tables of the
//! P2TR shape differ after the third ladder.
bool g_audit_p2tr = false;

uint32_t CellAuditStage(uint32_t r, std::vector<std::pair<uint32_t, std::string>>* table)
{
    static const std::vector<std::pair<uint32_t, std::string>> t16 = {
        {STAGE_HMAC0, "HMAC0 HKDF-Extract"}, {STAGE_HMAC1, "HMAC1 HKDF-Expand"}, {STAGE_POSEIDON, "Poseidon Cx"},
        {STAGE_POSEIDON + 31, "gap after Poseidon"},
        {STAGE_HMAC2, "HMAC2 BIP32 master"}, {STAGE_MASTER_CHK, "master key check"},
        {STAGE_HMAC3, "HMAC3 CKD step 0"}, {STAGE_MODN0, "mod-n 0"},
        {STAGE_HMAC4, "HMAC4 CKD step 1"}, {STAGE_MODN1, "mod-n 1"},
        {STAGE_HMAC5, "HMAC5 CKD step 2"}, {STAGE_MODN2, "mod-n 2"},
        {STAGE_LADDER0, "ladder 0 double-and-add"}, {STAGE_LADDER0 + 256 * 72, "ladder 0 read-out"},
        {STAGE_HMAC6, "HMAC6 CKD step 3"}, {STAGE_MODN3, "mod-n 3"},
        {STAGE_LADDER1, "ladder 1 double-and-add"}, {STAGE_LADDER1 + 256 * 72, "ladder 1 read-out"},
        {STAGE_HMAC7, "HMAC7 CKD step 4"}, {STAGE_MODN4, "mod-n 4"},
        {STAGE_LADDER2, "ladder 2 double-and-add"}, {STAGE_LADDER2 + 256 * 72, "ladder 2 read-out"},
        {STAGE_SHA256_LOAD, "SHA-256 load"}, {STAGE_SHA256, "SHA-256"}, {STAGE_SWAP, "byte swap"},
        {STAGE_RIPEMD, "RIPEMD-160"}, {STAGE_LOAD2, "redeem script load"}, {STAGE_SHA256B, "SHA-256 of the redeem script"},
        {STAGE_SWAP2, "byte swap 2"}, {STAGE_RIPEMD2, "RIPEMD-160 of the redeem script"}, {ROW_ACTIVE_END, "last active row"}, {ROW_ACTIVE_END + 1, "after the active rows"},
    };
    static const std::vector<std::pair<uint32_t, std::string>> t17 = [] {
        std::vector<std::pair<uint32_t, std::string>> v;
        for (const auto& e : t16) if (e.first < STAGE_T_LOAD) v.push_back(e);
        v.push_back({STAGE_T_LOAD, "TapTweak load of x(P)"});
        v.push_back({STAGE_T_SHA, "TapTweak SHA-256"});
        v.push_back({STAGE_T_NEG, "even-y secret"});
        v.push_back({STAGE_T_MODN, "mod-n tweak addition"});
        v.push_back({STAGE_T_LADDER, "ladder 3 double-and-add"});
        v.push_back({STAGE_T_LADDER + 256 * 72, "ladder 3 read-out"});
        v.push_back({STAGE_T_PIN, "output key pin"});
        v.push_back({ROW_ACTIVE_END_P2TR, "last active row"});
        v.push_back({ROW_ACTIVE_END_P2TR + 1, "after the active rows"});
        return v;
    }();
    const auto& t = g_audit_p2tr ? t17 : t16;
    if (table != nullptr) *table = t;
    uint32_t id = 0;
    for (uint32_t i = 0; i < t.size(); ++i) if (r >= t[i].first) id = i;
    return id;
}

bool CellAudit(std::span<const uint8_t> seed64, const UnifiedSeedPublicInputs& pub, unsigned threads, CellAuditData& D)
{
    const Shape SH = ShapeOf(pub.source_family);
    g_audit_p2tr = SH.p2tr;
    DecodedPublicContext ctx{};
    std::string why;
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) return false;
    Trace T;
    if (!BuildTrace(seed64, pub, WitnessFaults{}, T, why)) return false;
    std::vector<std::vector<Fp>> ctrl;
    BuildUnifiedControls(pub, ctx QSAVE_TESTONLY_ARG(false), ctrl);
    Fp pub_cx[4], pub_h160[U_NTGT];
    PublicTargets(pub, ctx, pub_cx, pub_h160);
    const UFe beta = NativeCheckBeta();
    std::vector<std::vector<UFe>> aux;
    if (!BuildUnifiedAux(ctrl, T, beta, aux)) return false;

    const uint32_t NV = U_W + U_K;
    D.rows = SH.active_end + 2;
    D.main_cols = U_W; D.aux_cols = U_K; D.num_ctrl = SH.num_ctrl;
    D.n_constraints = CountConstraints(pub);
    D.n_lookup = 52;
    CellAuditStage(0, &D.stages);
    const uint32_t NS = static_cast<uint32_t>(D.stages.size());
    const uint32_t words = (D.n_constraints + 63) / 64;
    D.set_words = words;
    D.flags.assign(size_t(D.rows) * NV, 0);

    // (1) Rows on which each control column is non-zero, and whether any is non-zero
    //     after the last active row.
    D.ctrl_rows.assign(SH.num_ctrl, {});
    D.ctrl_nonzero_after_end = 0;
    for (uint32_t j = 0; j < SH.num_ctrl; ++j) {
        for (uint32_t r = 0; r < SH.N; ++r) {
            if (ctrl[j][r].IsZero()) continue;
            if (r > SH.active_end) ++D.ctrl_nonzero_after_end;
            auto& runs = D.ctrl_rows[j];
            if (!runs.empty() && runs.back().second + 1 == r) runs.back().second = r;
            else runs.push_back({r, r});
        }
    }

    // (2) Static reads at a random point with random controls: which constraints change
    //     when one variable (or one control) changes.
    {
        uint64_t st = 0x5150534156450001ULL;
        std::vector<UFe> cur(U_W), nxt(U_W), acur(U_K), anxt(U_K), C(SH.num_ctrl), base, got;
        for (auto& v : cur) v = RandFe(st);
        for (auto& v : nxt) v = RandFe(st);
        for (auto& v : acur) v = RandFe(st);
        for (auto& v : anxt) v = RandFe(st);
        for (auto& v : C) v = RandFe(st);
        const UFe rbeta = RandFe(st);
        auto eval = [&](std::vector<UFe>& into) {
            into.clear();
            EmitAllUnifiedConstraints<UFe>(cur.data(), nxt.data(), acur.data(), anxt.data(), C.data(), rbeta,
                                           pub_cx, pub_h160, [&](const UFe& v) { into.push_back(v); });
        };
        eval(base);
        auto diff = [&](std::vector<uint32_t>& out) {
            eval(got);
            for (uint32_t i = 0; i < base.size(); ++i) if (got[i] != base[i]) out.push_back(i);
        };
        D.static_reads.assign(2 * NV, {});
        for (uint32_t role = 0; role < 2; ++role) {
            for (uint32_t c = 0; c < NV; ++c) {
                UFe& cell = (c < U_W) ? (role == 0 ? cur[c] : nxt[c]) : (role == 0 ? acur[c - U_W] : anxt[c - U_W]);
                const UFe keep = cell;
                cell = cell + RandFe(st);
                diff(D.static_reads[role * NV + c]);
                cell = keep;
            }
        }
        D.ctrl_deps.assign(D.n_constraints, {});
        for (uint32_t j = 0; j < SH.num_ctrl; ++j) {
            const UFe keep = C[j];
            C[j] = C[j] + RandFe(st);
            std::vector<uint32_t> ch;
            diff(ch);
            for (uint32_t i : ch) D.ctrl_deps[i].push_back(j);
            C[j] = keep;
        }
    }

    // (3) On the honest witness: change one cell and see which constraints notice.
    if (threads < 1) threads = 1;
    std::vector<std::vector<uint64_t>> tsets(threads, std::vector<uint64_t>(size_t(NS) * NV * 2 * words, 0));
    std::vector<std::thread> pool;
    std::atomic<uint32_t> next_row{0};
    for (unsigned th = 0; th < threads; ++th) {
        pool.emplace_back([&, th]() {
            std::vector<UFe> prev(U_W), cur(U_W), nxt(U_W), aprev(U_K), acur(U_K), anxt(U_K), Cr(SH.num_ctrl), Cp(SH.num_ctrl);
            auto& sets = tsets[th];
            for (;;) {
                const uint32_t r = next_row.fetch_add(1);
                if (r >= D.rows) break;
                const uint32_t rn = r + 1, rp = (r == 0) ? SH.N - 1 : r - 1;
                for (uint32_t c = 0; c < U_W; ++c) { prev[c] = B2(T[c][rp]); cur[c] = B2(T[c][r]); nxt[c] = B2(T[c][rn]); }
                for (uint32_t k = 0; k < U_K; ++k) { aprev[k] = aux[k][rp]; acur[k] = aux[k][r]; anxt[k] = aux[k][rn]; }
                bool any_r = false, any_p = false;
                for (uint32_t j = 0; j < SH.num_ctrl; ++j) {
                    Cr[j] = B2(ctrl[j][r]); Cp[j] = B2(ctrl[j][rp]);
                    any_r = any_r || !ctrl[j][r].IsZero(); any_p = any_p || !ctrl[j][rp].IsZero();
                }
                const uint32_t stage = CellAuditStage(r, nullptr);
                uint64_t rng = 0xC311A0D1ULL * (uint64_t(r) + 1);
                for (uint32_t c = 0; c < NV; ++c) {
                    UFe& cell = (c < U_W) ? cur[c] : acur[c - U_W];
                    const UFe keep = cell;
                    uint8_t fl = keep.IsZero() ? 0 : 1;
                    auto probe = [&](bool record, bool& nl, bool& lu) {
                        for (uint32_t role = 0; role < 2; ++role) {
                            if (role == 0 ? !any_r : !any_p) continue;
                            uint64_t* set = record ? &sets[((size_t(stage) * NV + c) * 2 + role) * words] : nullptr;
                            uint32_t idx = 0;
                            auto emit = [&](const UFe& v) {
                                if (!v.IsZero()) {
                                    if (idx < D.n_lookup) lu = true; else nl = true;
                                    if (set != nullptr) set[idx >> 6] |= (1ULL << (idx & 63));
                                }
                                ++idx;
                            };
                            if (role == 0)
                                EmitAllUnifiedConstraints<UFe>(cur.data(), nxt.data(), acur.data(), anxt.data(), Cr.data(), beta, pub_cx, pub_h160, emit);
                            else
                                EmitAllUnifiedConstraints<UFe>(prev.data(), cur.data(), aprev.data(), acur.data(), Cp.data(), beta, pub_cx, pub_h160, emit);
                        }
                    };
                    bool nl = false, lu = false;
                    cell = keep + ((c < U_W) ? B2(RandFp(rng)) : RandFe(rng));
                    probe(true, nl, lu);
                    if (nl) fl |= 2;
                    if (lu) fl |= 4;
                    if (c < U_W && (nl || lu) && (keep.IsZero() || keep == UFe::One())) {
                        bool fnl = false, flu = false;
                        cell = keep.IsZero() ? UFe::One() : UFe::Zero();
                        probe(false, fnl, flu);
                        fl |= 8;
                        if (fnl) fl |= 16;
                        if (flu) fl |= 32;
                    }
                    cell = keep;
                    D.flags[size_t(r) * NV + c] = fl;
                }
            }
        });
    }
    for (auto& t : pool) t.join();
    D.stage_sets.assign(size_t(NS) * NV * 2 * words, 0);
    for (const auto& ts : tsets)
        for (size_t i = 0; i < ts.size(); ++i) D.stage_sets[i] |= ts[i];
    return true;
}

bool CellConnectivity(const UnifiedSeedPublicInputs& pub, unsigned threads, CellConnectivityData& D)
{
    const Shape SH = ShapeOf(pub.source_family);
    g_audit_p2tr = SH.p2tr;
    DecodedPublicContext ctx{};
    std::string why;
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) return false;
    std::vector<std::vector<Fp>> ctrl;
    BuildUnifiedControls(pub, ctx QSAVE_TESTONLY_ARG(false), ctrl);
    Fp pub_cx[4], pub_h160[U_NTGT];
    PublicTargets(pub, ctx, pub_cx, pub_h160);
    const uint32_t NV = U_W + U_K, NVAR = 2 * NV;
    D.rows = SH.active_end + 2;
    D.vars = NVAR;

    // Rows are grouped by the pattern of their control values, each value classed as
    // zero, one or other. One row of each group is analysed; a second one checks the grouping.
    std::map<std::string, uint32_t> ids;
    std::vector<uint32_t> first, last;
    auto classOf = [&](uint32_t r) {
        std::string key(SH.num_ctrl, '0');
        for (uint32_t j = 0; j < SH.num_ctrl; ++j) key[j] = ctrl[j][r].IsZero() ? '0' : (ctrl[j][r] == Fp::One() ? '1' : '2');
        auto it = ids.find(key);
        if (it == ids.end()) { it = ids.emplace(key, static_cast<uint32_t>(first.size())).first; first.push_back(r); last.push_back(r); }
        else last[it->second] = r;
        return it->second;
    };
    D.row_class.resize(D.rows);
    for (uint32_t r = 0; r < D.rows; ++r) D.row_class[r] = classOf(r);
    D.wrap_class = classOf(SH.N - 1); // the row before row 0
    const uint32_t NCLS = static_cast<uint32_t>(first.size());
    D.n_classes = NCLS;
    D.class_bits.assign(size_t(NCLS) * NVAR, 0);
    std::vector<uint8_t> check(size_t(NCLS) * NVAR, 0);

    auto analyse = [&](uint32_t r, uint8_t* bits) {
        uint64_t st = 0xC0117EC7ULL * (uint64_t(r) + 3);
        std::vector<UFe> cur(U_W), nxt(U_W), acur(U_K), anxt(U_K), C(SH.num_ctrl), base, got;
        for (auto& v : cur) v = RandFe(st);
        for (auto& v : nxt) v = RandFe(st);
        for (auto& v : acur) v = RandFe(st);
        for (auto& v : anxt) v = RandFe(st);
        for (uint32_t j = 0; j < SH.num_ctrl; ++j) C[j] = B2(ctrl[j][r]);
        const UFe rbeta = RandFe(st);
        auto eval = [&](std::vector<UFe>& into) {
            into.clear();
            EmitAllUnifiedConstraints<UFe>(cur.data(), nxt.data(), acur.data(), anxt.data(), C.data(), rbeta,
                                           pub_cx, pub_h160, [&](const UFe& v) { into.push_back(v); });
        };
        eval(base);
        std::vector<std::vector<uint32_t>> changed(NVAR);
        std::vector<uint32_t> readers(base.size(), 0);
        for (uint32_t v = 0; v < NVAR; ++v) {
            const uint32_t role = v / NV, c = v % NV;
            UFe& cell = (c < U_W) ? (role == 0 ? cur[c] : nxt[c]) : (role == 0 ? acur[c - U_W] : anxt[c - U_W]);
            const UFe keep = cell;
            cell = cell + RandFe(st);
            eval(got);
            for (uint32_t i = 0; i < base.size(); ++i) if (got[i] != base[i]) { changed[v].push_back(i); ++readers[i]; }
            cell = keep;
        }
        for (uint32_t v = 0; v < NVAR; ++v) {
            uint8_t b = changed[v].empty() ? 0 : 1;
            for (uint32_t i : changed[v]) if (readers[i] >= 2) { b |= 2; break; }
            bits[v] = b;
        }
    };
    if (threads < 1) threads = 1;
    std::atomic<uint32_t> next{0};
    std::vector<std::thread> pool;
    for (unsigned th = 0; th < threads; ++th) {
        pool.emplace_back([&]() {
            for (;;) {
                const uint32_t k = next.fetch_add(1);
                if (k >= NCLS) break;
                analyse(first[k], &D.class_bits[size_t(k) * NVAR]);
                if (last[k] != first[k]) analyse(last[k], &check[size_t(k) * NVAR]);
            }
        });
    }
    for (auto& t : pool) t.join();
    D.classes_checked = 0;
    D.check_mismatches = 0;
    for (uint32_t k = 0; k < NCLS; ++k) {
        if (last[k] == first[k]) continue;
        ++D.classes_checked;
        for (uint32_t v = 0; v < NVAR; ++v)
            if (check[size_t(k) * NVAR + v] != D.class_bits[size_t(k) * NVAR + v]) { ++D.check_mismatches; break; }
    }
    return true;
}

// ----------------------------------------------------------------------------
// Multi-cell rank test; see KernelOptions in the test header.
// ----------------------------------------------------------------------------
namespace {
using KVec = std::vector<std::pair<uint16_t, Fp>>;
struct KPivot { uint16_t col; KVec row; };

const Fp* KFind(const KVec& v, uint16_t c)
{
    auto it = std::lower_bound(v.begin(), v.end(), c, [](const std::pair<uint16_t, Fp>& e, uint16_t k) { return e.first < k; });
    return (it != v.end() && it->first == c) ? &it->second : nullptr;
}
void KErase(KVec& v, uint16_t c)
{
    auto it = std::lower_bound(v.begin(), v.end(), c, [](const std::pair<uint16_t, Fp>& e, uint16_t k) { return e.first < k; });
    if (it != v.end() && it->first == c) v.erase(it);
}

enum KBand { KB_NONE, KB_H, KB_P, KB_M, KB_E, KB_S, KB_R };
KBand KBandOfRow(uint32_t r)
{
    if (g_audit_p2tr && r >= STAGE_T_LOAD) {
        if (r < STAGE_T_SHA) return KB_E;
        if (r < STAGE_T_NEG) return KB_S;
        if (r < STAGE_T_MODN) return KB_E;
        if (r < STAGE_T_LADDER) return KB_M;
        if (r < STAGE_T_PIN) return KB_E;
        return KB_NONE;
    }
    static const std::vector<std::pair<uint32_t, KBand>> t = {
        {STAGE_HMAC0, KB_H}, {STAGE_POSEIDON, KB_P}, {STAGE_POSEIDON + 31, KB_NONE}, {STAGE_HMAC2, KB_H},
        {STAGE_MASTER_CHK, KB_M}, {STAGE_HMAC3, KB_H}, {STAGE_MODN0, KB_M}, {STAGE_HMAC4, KB_H}, {STAGE_MODN1, KB_M},
        {STAGE_HMAC5, KB_H}, {STAGE_MODN2, KB_M}, {STAGE_LADDER0, KB_E}, {STAGE_HMAC6, KB_H}, {STAGE_MODN3, KB_M},
        {STAGE_LADDER1, KB_E}, {STAGE_HMAC7, KB_H}, {STAGE_MODN4, KB_M}, {STAGE_LADDER2, KB_E},
        {STAGE_SHA256_LOAD, KB_E}, {STAGE_SHA256, KB_S}, {STAGE_SWAP, KB_E}, {STAGE_RIPEMD, KB_R},
        {STAGE_LOAD2, KB_E}, {STAGE_SHA256B, KB_S}, {STAGE_SWAP2, KB_E}, {STAGE_RIPEMD2, KB_R}, {ROW_ACTIVE_END, KB_NONE},
    };
    KBand b = KB_NONE;
    for (const auto& e : t) if (r >= e.first) b = e.second;
    return b;
}
std::string KCellName(uint32_t row, uint32_t col)
{
    auto ix = [](const char* n, uint32_t i) { return std::string(n) + "[" + std::to_string(i) + "]"; };
    auto limb = [](const char* n, uint32_t i) { return std::string(n) + "[" + std::to_string(i / 2) + "]." + ((i & 1) ? "hi" : "lo"); };
    if (col < COL_BUS_K) return ix("BUS_SEED", col);
    if (col < COL_BUS_C) return ix("BUS_K", col - COL_BUS_K);
    if (col < COL_BUS_SERP_PAR) return ix("BUS_C", col - COL_BUS_C);
    if (col == COL_BUS_SERP_PAR) return "BUS_SERP_PAR";
    if (col < COL_LU_MULT) return ix("BUS_SERP_X", col - COL_BUS_SERP_X);
    if (col == COL_LU_MULT) return "LU_MULT";
    const uint32_t w = col - WORK_BASE;
    switch (KBandOfRow(row)) {
    case KB_H:
        if (col < H_OS) return limb("H_IS", col - H_IS);
        if (col < H_W) return limb("H_OS", col - H_OS);
        if (col < H_T2) return limb("H_W", col - H_W);
        if (col < H_S0) return limb("H_T2", col - H_T2);
        if (col < H_CARRY) return limb("H_S0", col - H_S0);
        if (col < H_HIN) return ix("H_CARRY", col - H_CARRY);
        if (col < H_INNER) return limb("H_HIN", col - H_HIN);
        if (col < H_BITS) return limb("H_INNER", col - H_INNER);
        if (col < H_BITS + 256) return "H_BITS[" + std::to_string((col - H_BITS) / 64) + "][" + std::to_string((col - H_BITS) % 64) + "]";
        break;
    case KB_P:
        if (w < 12) return ix("P_ST", w);
        if (w < 24) return ix("P_Y", w - 12);
        if (w < 36) return ix("P_Z", w - 24);
        if (w < 48) return ix("P_W", w - 36);
        break;
    case KB_M:
    case KB_E:
        if (col < E_BIT) return "BANK[" + std::to_string(w / 16) + "][" + std::to_string(w % 16) + "]";
        if (col == E_BIT) return "E_BIT";
        if (col < E_Q) return ix("E_SBL", col - E_SBL);
        if (col < E_C) return ix("E_Q", col - E_Q);
        if (col < E_BYTES) return ix("E_C", col - E_C);
        if (col < E_BYTES + U_BYTE_LOOKUPS) return ix("E_BYTES", col - E_BYTES);
        break;
    case KB_S:
        if (w < 8) return ix("S_IN", w);
        if (w < 16) return ix("S_NEW", w - 8);
        if (w < 272) return "S_BITS[" + std::to_string((w - 16) / 32) + "][" + std::to_string((w - 16) % 32) + "]";
        if (w == 272) return "S_T1";
        if (w == 273) return "S_T2";
        if (w < 289) return ix("S_CARRY", w - 274);
        if (col < S_OUT) return ix("S_WSR", col - S_WSR);
        if (col < S_FFC) return ix("S_OUT", col - S_OUT);
        if (col < S_FFC + 8) return ix("S_FFC", col - S_FFC);
        break;
    case KB_R:
        for (uint32_t line = 0; line < 2; ++line) {
            const uint32_t b = line * 135;
            const std::string L = line == 0 ? "RL_" : "RR_";
            if (w >= b && w < b + 5) return L + "STATE[" + std::to_string(w - b) + "]";
            if (w >= b + 5 && w < b + 133) return L + "BITS[" + std::to_string((w - b - 5) / 32) + "][" + std::to_string((w - b - 5) % 32) + "]";
            if (w == b + 133) return L + "C1";
            if (w == b + 134) return L + "C2";
        }
        if (w >= 270 && w < 286) return ix("R_X", w - 270);
        if (w >= 286 && w < 291) return ix("R_OUT", w - 286);
        if (w >= 291 && w < 296) return ix("R_CC", w - 291);
        if (w >= 296 && w < 300) return ix("R_C1BIT", w - 296);
        break;
    default: break;
    }
    return ix("WORK", w);
}

//! One elimination step. `R` holds equations on the cells of row r (variables 0..W-1)
//! and of row r+1 (W..2W-1). The cells of row r are eliminated; what is left are
//! equations on row r+1 alone (`next`). `pivots` (in order) express the eliminated
//! cells; `state[c]` for c < W: 0 free, 1 fixed at zero, 2 eliminated.
void KSolveStep(std::vector<KVec>& R, std::vector<KPivot>& pivots, std::vector<KVec>& next,
                std::vector<uint8_t>& state, std::vector<uint8_t>& touched)
{
    const uint32_t W = U_W;
    std::vector<std::vector<uint32_t>> col_rows(2 * W);
    for (uint32_t rid = 0; rid < R.size(); ++rid)
        for (const auto& e : R[rid]) col_rows[e.first].push_back(rid);
    state.assign(2 * W, 0);
    touched.assign(W, 0);
    for (uint32_t c = 0; c < W; ++c) touched[c] = col_rows[c].empty() ? 0 : 1;
    std::vector<uint8_t> dead(R.size(), 0);
    std::vector<uint32_t> queue;
    for (uint32_t rid = 0; rid < R.size(); ++rid) if (R[rid].size() == 1) queue.push_back(rid);
    std::vector<uint16_t> next_pins;
    auto drain = [&]() {
        while (!queue.empty()) {
            const uint32_t rid = queue.back();
            queue.pop_back();
            if (dead[rid] || R[rid].size() != 1) continue;
            const uint16_t c = R[rid][0].first;
            dead[rid] = 1;
            R[rid].clear();
            if (state[c] == 1) continue;
            state[c] = 1;
            if (c >= W) next_pins.push_back(static_cast<uint16_t>(c - W));
            for (uint32_t r2 : col_rows[c]) {
                if (dead[r2]) continue;
                KErase(R[r2], c);
                if (R[r2].size() == 1) queue.push_back(r2);
                else if (R[r2].empty()) dead[r2] = 1;
            }
        }
    };
    drain();
    KVec merged;
    for (;;) {
        uint32_t best = 0xFFFFFFFFu;
        size_t best_sz = static_cast<size_t>(-1);
        for (uint32_t rid = 0; rid < R.size(); ++rid) {
            if (dead[rid] || R[rid].empty() || R[rid][0].first >= W) continue;
            if (R[rid].size() < best_sz) { best = rid; best_sz = R[rid].size(); }
        }
        if (best == 0xFFFFFFFFu) break;
        uint16_t pc = R[best][0].first;
        size_t pc_occ = col_rows[pc].size();
        for (const auto& e : R[best]) {
            if (e.first >= W) break;
            if (col_rows[e.first].size() < pc_occ) { pc = e.first; pc_occ = col_rows[e.first].size(); }
        }
        const Fp pinv = KFind(R[best], pc)->Inv();
        KVec prow = std::move(R[best]);
        R[best].clear();
        dead[best] = 1;
        state[pc] = 2;
        for (uint32_t r2 : col_rows[pc]) {
            if (dead[r2]) continue;
            const Fp* f = KFind(R[r2], pc);
            if (f == nullptr) continue;
            const Fp m = Fp::Zero() - (*f) * pinv;
            detail::SdCombine(merged, R[r2], Fp::One(), prow, m);
            for (const auto& e : merged) if (KFind(R[r2], e.first) == nullptr) col_rows[e.first].push_back(r2);
            R[r2].swap(merged);
            if (R[r2].size() == 1) queue.push_back(r2);
            else if (R[r2].empty()) dead[r2] = 1;
        }
        pivots.push_back({pc, std::move(prow)});
        drain();
    }
    next.clear();
    for (uint32_t rid = 0; rid < R.size(); ++rid) {
        if (dead[rid] || R[rid].empty()) continue;
        KVec v;
        v.reserve(R[rid].size());
        for (const auto& e : R[rid]) v.emplace_back(static_cast<uint16_t>(e.first - W), e.second);
        next.push_back(std::move(v));
    }
    for (uint16_t c : next_pins) next.push_back(KVec{{c, Fp::One()}});
}

std::string KCoefStr(const Fp& x)
{
    const uint64_t v = x.m_val, n = Fp::MODULUS - v;
    if (v < (1ULL << 40)) return std::to_string(v);
    if (n < (1ULL << 40)) return "-" + std::to_string(n);
    char buf[32];
    snprintf(buf, sizeof(buf), "0x%016llx", static_cast<unsigned long long>(v));
    return buf;
}
} // namespace

std::vector<uint32_t> ConstraintsReading(const UnifiedSeedPublicInputs& pub, const std::vector<uint32_t>& cur_cols,
                                         const std::vector<uint32_t>& ctrl_cols)
{
    const Shape SH = ShapeOf(pub.source_family);
    std::vector<uint32_t> out;
    DecodedPublicContext ctx{};
    std::string why;
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) return out;
    Fp pub_cx[4], pub_h160[U_NTGT];
    PublicTargets(pub, ctx, pub_cx, pub_h160);
    uint64_t st = 0x52414E4B00000001ULL;
    std::vector<UFe> cur(U_W), nxt(U_W), acur(U_K), anxt(U_K), C(SH.num_ctrl), base, got;
    for (auto& v : cur) v = RandFe(st);
    for (auto& v : nxt) v = RandFe(st);
    for (auto& v : acur) v = RandFe(st);
    for (auto& v : anxt) v = RandFe(st);
    for (auto& v : C) v = RandFe(st);
    const UFe rbeta = RandFe(st);
    auto eval = [&](std::vector<UFe>& into) {
        into.clear();
        EmitAllUnifiedConstraints<UFe>(cur.data(), nxt.data(), acur.data(), anxt.data(), C.data(), rbeta,
                                       pub_cx, pub_h160, [&](const UFe& v) { into.push_back(v); });
    };
    eval(base);
    std::set<uint32_t> hit;
    for (uint32_t c : cur_cols) {
        const UFe keep = cur[c];
        cur[c] = cur[c] + RandFe(st);
        eval(got);
        for (uint32_t i = 0; i < base.size(); ++i) if (got[i] != base[i]) hit.insert(i);
        cur[c] = keep;
    }
    for (uint32_t c : ctrl_cols) {
        const UFe keep = C[c];
        C[c] = C[c] + RandFe(st);
        eval(got);
        for (uint32_t i = 0; i < base.size(); ++i) if (got[i] != base[i]) hit.insert(i);
        C[c] = keep;
    }
    out.assign(hit.begin(), hit.end());
    return out;
}

std::vector<std::string> LadderProgramAudit()
{
    std::vector<std::string> out;
    const auto& chains = detail::Alg7Chains();
    std::set<int> written = {0, 1, 2}; // the accumulator, tied to the step before (or to the start value)
    auto ok = [&](int b) {
        return b == detail::U_BANK_ONE || b == detail::U_BANK_QX || b == detail::U_BANK_QY || b == detail::U_BANK_QZ || written.count(b) != 0;
    };
    for (size_t ch = 0; ch < chains.size(); ++ch) {
        for (const auto& tm : chains[ch].A)
            if (!ok(tm.bank)) out.push_back("chain " + std::to_string(ch) + " reads bank " + std::to_string(tm.bank) + " before any chain of the step writes it");
        for (const auto& tm : chains[ch].B)
            if (!ok(tm.bank)) out.push_back("chain " + std::to_string(ch) + " reads bank " + std::to_string(tm.bank) + " before any chain of the step writes it");
        written.insert(chains[ch].out);
    }
    for (int b : {3, 4, 5})
        if (written.count(b) == 0) out.push_back("bank " + std::to_string(b) + " is copied to the next step and no chain writes it");
    return out;
}

bool BackwardLinkAudit(std::span<const uint8_t> seed64, const UnifiedSeedPublicInputs& pub, unsigned threads,
                       std::map<std::string, FreshCellClass>& out, uint64_t& cells_read, uint64_t& cells_linked)
{
    const Shape SH = ShapeOf(pub.source_family);
    g_audit_p2tr = SH.p2tr;
    DecodedPublicContext ctx{};
    std::string why;
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) return false;
    Trace T;
    if (!BuildTrace(seed64, pub, WitnessFaults{}, T, why)) return false;
    std::vector<std::vector<Fp>> ctrl;
    BuildUnifiedControls(pub, ctx QSAVE_TESTONLY_ARG(false), ctrl);
    Fp pub_cx[4], pub_h160[U_NTGT];
    PublicTargets(pub, ctx, pub_cx, pub_h160);
    const uint32_t W = U_W, N_LOOKUP = 52, rows = SH.active_end + 1;
    // One bit per (row, column): read as a current-row cell; written as a next-row cell.
    std::vector<std::vector<uint8_t>> rd(rows, std::vector<uint8_t>(W, 0)), wr(rows, std::vector<uint8_t>(W, 0));
    std::atomic<uint32_t> nextr{0};
    std::vector<std::thread> pool;
    if (threads < 1) threads = 1;
    for (unsigned th = 0; th < threads; ++th)
        pool.emplace_back([&]() {
            std::vector<detail::SparseDual> cur(U_W), nxt(U_W), acur(U_K), anxt(U_K), C(SH.num_ctrl);
            for (;;) {
                const uint32_t r = nextr.fetch_add(1);
                if (r >= rows) break;
                for (uint32_t c = 0; c < U_W; ++c) {
                    cur[c] = detail::SparseDual{}; nxt[c] = detail::SparseDual{};
                    cur[c].v = T[c][r]; cur[c].g.assign(1, {static_cast<uint16_t>(c), Fp::One()}); cur[c].dep = true;
                    nxt[c].v = T[c][r + 1]; nxt[c].g.assign(1, {static_cast<uint16_t>(W + c), Fp::One()}); nxt[c].dep = true;
                }
                for (uint32_t j = 0; j < SH.num_ctrl; ++j) { C[j] = detail::SparseDual{}; C[j].v = ctrl[j][r]; }
                const detail::SparseDual beta{};
                uint32_t idx = 0;
                EmitAllUnifiedConstraints<detail::SparseDual>(cur.data(), nxt.data(), acur.data(), anxt.data(), C.data(), beta,
                                                              pub_cx, pub_h160, [&](const detail::SparseDual& v) {
                    if (idx >= N_LOOKUP)
                        for (const auto& e : v.g) {
                            if (e.second.IsZero()) continue;
                            if (e.first < W) rd[r][e.first] = 1; else wr[r][e.first - W] = 1;
                        }
                    ++idx;
                });
            }
        });
    for (auto& t : pool) t.join();
    std::vector<std::pair<uint32_t, std::string>> stages;
    CellAuditStage(0, &stages);
    auto on = [&](uint32_t c, uint32_t r) { return !ctrl[c][r].IsZero(); };
    auto rowClass = [&](uint32_t r) -> std::string {
        const uint32_t sid = CellAuditStage(r, nullptr);
        const uint32_t off = r - stages[sid].first;
        switch (KBandOfRow(r)) {
        case KB_H: {
            const uint32_t blk = off / SHA512_BLK_ROWS, o = off % SHA512_BLK_ROWS;
            std::string k = "block " + std::to_string(blk) + ", ";
            if (o == 160) return k + "feed-forward row";
            const uint32_t t = o / 2;
            if (o == 0) return k + "first row";
            return k + ((o & 1) ? "odd row" : "even row") + (t < 16 ? ", round below 16" : ", round 16 or more");
        }
        case KB_E:
            if (off >= 256 * 72 || stages[sid].second.find("read-out") != std::string::npos || stages[sid].second.find("ladder") == std::string::npos)
                return "row " + std::to_string(off);
            return std::string(off < 72 ? "first step, " : "later step, ") + "chain " + std::to_string((off % 72) / 4) + ", sub-row " + std::to_string(off % 4);
        case KB_S: return off == 0 ? "first row" : (on(CL::S_LAST, r) ? "last round" : (off < 16 ? "round below 16" : "round 16 or more"));
        case KB_R: return off == 0 ? "first row" : (on(CL::R_C, r) ? "combine row" : "round row");
        case KB_P: return off == 0 ? "first row" : (off == 30 ? "output row" : "round row");
        default: return "row " + std::to_string(off);
        }
    };
    auto stageKind = [&](uint32_t r) {
        std::string n = stages[CellAuditStage(r, nullptr)].second;
        // one line for the eight HMACs of a kind, the five mod-n additions and the three ladders
        if (n.rfind("HMAC", 0) == 0 && n.find("CKD") != std::string::npos) return std::string("HMAC CKD");
        if (n.rfind("mod-n", 0) == 0) return std::string("mod-n addition");
        if (n.rfind("ladder", 0) == 0) return n.find("read-out") != std::string::npos ? std::string("ladder read-out") : std::string("ladder double-and-add");
        return n;
    };
    auto generic = [](std::string n) {
        // H_BITS[b][i] -> H_BITS[b][]; byte slots and the bit columns of the other bands lose their index
        const auto p = n.rfind('[');
        if (n.rfind("H_BITS", 0) == 0 && p != std::string::npos) return n.substr(0, p) + "[]";
        for (const char* pre : {"E_BYTES", "S_BIT", "R_BIT", "E_C", "E_Q"})
            if (n.rfind(pre, 0) == 0 && p != std::string::npos) return n.substr(0, p) + "[]";
        return n;
    };
    cells_read = cells_linked = 0;
    for (uint32_t r = 1; r < rows; ++r) {
        for (uint32_t c = 0; c < W; ++c) {
            const bool linked = wr[r - 1][c] != 0;
            const bool read = rd[r][c] != 0 || linked || (r + 1 <= rows - 1 && false);
            if (!read) continue;
            ++cells_read;
            if (linked) { ++cells_linked; continue; }
            auto& f = out[stageKind(r) + " | " + rowClass(r) + " | " + generic(KCellName(r, c))];
            if (f.count == 0) f.first_row = r;
            f.last_row = r;
            ++f.count;
        }
    }
    return true;
}

bool KernelSweep(std::span<const uint8_t> seed64, const UnifiedSeedPublicInputs& pub, const KernelOptions& opt, KernelData& D)
{
    const Shape SH = ShapeOf(pub.source_family);
    g_audit_p2tr = SH.p2tr;
    DecodedPublicContext ctx{};
    std::string why;
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) return false;
    Trace T;
    if (!BuildTrace(seed64, pub, WitnessFaults{}, T, why)) return false;
    std::vector<std::vector<Fp>> ctrl;
    BuildUnifiedControls(pub, ctx QSAVE_TESTONLY_ARG(false), ctrl);
    Fp pub_cx[4], pub_h160[U_NTGT];
    PublicTargets(pub, ctx, pub_cx, pub_h160);
    const uint32_t W = U_W;
    D = KernelData{};
    D.n_constraints = CountConstraints(pub);
    const uint32_t N_LOOKUP = 52;

    // The boundary constraints: those whose value moves when the public outputs move.
    {
        uint64_t st = 0x52414E4B00000002ULL;
        std::vector<UFe> cur(U_W), nxt(U_W), acur(U_K), anxt(U_K), C(SH.num_ctrl), a, b;
        for (auto& v : cur) v = RandFe(st);
        for (auto& v : nxt) v = RandFe(st);
        for (auto& v : acur) v = RandFe(st);
        for (auto& v : anxt) v = RandFe(st);
        for (auto& v : C) v = RandFe(st);
        const UFe rbeta = RandFe(st);
        Fp cx2[4], h2[U_NTGT];
        for (int i = 0; i < 4; ++i) cx2[i] = pub_cx[i] + Fp::One();
        // Every public value moves; the shape flag stays, so both lists have the same constraints.
        for (size_t i = 0; i < U_NTGT; ++i) h2[i] = (i == U_TGT_P2TR) ? pub_h160[i] : pub_h160[i] + Fp::One();
        EmitAllUnifiedConstraints<UFe>(cur.data(), nxt.data(), acur.data(), anxt.data(), C.data(), rbeta, pub_cx, pub_h160,
                                       [&](const UFe& v) { a.push_back(v); });
        EmitAllUnifiedConstraints<UFe>(cur.data(), nxt.data(), acur.data(), anxt.data(), C.data(), rbeta, cx2, h2,
                                       [&](const UFe& v) { b.push_back(v); });
        for (uint32_t i = 0; i < a.size(); ++i) if (a[i] != b[i]) D.public_constraints.push_back(i);
    }
    std::vector<uint8_t> drop(D.n_constraints, 0);
    for (uint32_t i = 0; i < N_LOOKUP; ++i) drop[i] = 1;
    if (opt.free_public) for (uint32_t i : D.public_constraints) drop[i] = 2;
    for (uint32_t i : opt.skip) if (i < drop.size()) drop[i] = 3;

    auto on = [&](uint32_t c, uint32_t r) { return !ctrl[c][r].IsZero(); };
    auto rigid = [&](uint32_t r, uint32_t col) {
        if ((on(CL::H_E, r) || on(CL::H_O, r) || on(CL::H_FF, r)) && col >= H_BITS && col < H_BITS + 256) return true;
        if (on(CL::S_ACT, r) && col >= S_BASE + 16 && col < S_BASE + 16 + 256) return true;
        if (on(CL::R_R, r)) {
            const uint32_t w = col - R_BASE;
            if ((w >= 5 && w < 133) || (w >= 140 && w < 268)) return true;
        }
        return false;
    };

    const uint32_t last = (opt.row_limit != 0 && opt.row_limit < SH.active_end) ? opt.row_limit : SH.active_end;
    D.rows = last + 1;
    std::vector<std::vector<KPivot>> piv_store(D.rows);
    std::unordered_set<uint64_t> relaxed;
    auto key = [](uint32_t r, uint32_t c) { return (uint64_t(r) << 16) | c; };
    std::vector<std::vector<KernelCell>> dirs;

    struct JRow { uint32_t idx; KVec g; bool nl; };
    auto jac = [&](uint32_t r, std::vector<JRow>& out, uint64_t& nonzero) {
        std::vector<detail::SparseDual> cur(U_W), nxt(U_W), acur(U_K), anxt(U_K), C(SH.num_ctrl);
        for (uint32_t c = 0; c < U_W; ++c) {
            cur[c].v = T[c][r]; cur[c].g.assign(1, {static_cast<uint16_t>(c), Fp::One()}); cur[c].dep = true;
            nxt[c].v = T[c][r + 1]; nxt[c].g.assign(1, {static_cast<uint16_t>(W + c), Fp::One()}); nxt[c].dep = true;
        }
        for (uint32_t j = 0; j < SH.num_ctrl; ++j) C[j].v = ctrl[j][r];
        const detail::SparseDual beta{};
        uint32_t idx = 0;
        EmitAllUnifiedConstraints<detail::SparseDual>(cur.data(), nxt.data(), acur.data(), anxt.data(), C.data(), beta,
                                                      pub_cx, pub_h160, [&](const detail::SparseDual& v) {
            if (idx >= N_LOOKUP) {
                if (!v.v.IsZero()) ++nonzero;
                if (!v.g.empty()) out.push_back({idx, v.g, v.nl});
            }
            ++idx;
        });
    };

    auto backsub = [&](uint32_t r, uint16_t c) {
        std::vector<KernelCell> cells;
        std::unordered_map<uint16_t, Fp> cv, nv;
        cv[c] = Fp::One();
        for (int64_t s = r; s >= 0; --s) {
            const auto& pv = piv_store[static_cast<size_t>(s)];
            for (size_t k = pv.size(); k-- > 0;) {
                Fp acc = Fp::Zero(), pcoef = Fp::One();
                for (const auto& e : pv[k].row) {
                    if (e.first == pv[k].col) { pcoef = e.second; continue; }
                    const auto& m = (e.first < W) ? cv : nv;
                    const auto it = m.find(static_cast<uint16_t>(e.first < W ? e.first : e.first - W));
                    if (it != m.end()) acc = acc + e.second * it->second;
                }
                if (!acc.IsZero()) cv[pv[k].col] = Fp::Zero() - acc * pcoef.Inv();
            }
            bool any = false;
            for (const auto& [col, val] : cv) if (!val.IsZero()) { cells.push_back({static_cast<uint32_t>(s), col, val}); any = true; }
            if (!any) break;
            nv = std::move(cv);
            cv.clear();
        }
        std::sort(cells.begin(), cells.end(), [](const KernelCell& a, const KernelCell& b) { return a.row != b.row ? a.row < b.row : a.col < b.col; });
        return cells;
    };

    std::vector<std::pair<uint32_t, std::string>> stages;
    CellAuditStage(0, &stages);
    unsigned threads = opt.threads < 1 ? 1 : opt.threads;
    const uint32_t BATCH = 384;
    std::vector<KVec> frontier;
    std::vector<uint8_t> prev_ref(W, 0);
    for (uint32_t b0 = 0; b0 <= last; b0 += BATCH) {
        const uint32_t b1 = std::min(last + 1, b0 + BATCH);
        std::vector<std::vector<JRow>> J(b1 - b0);
        std::vector<uint64_t> bad(threads, 0);
        std::atomic<uint32_t> nextr{b0};
        std::vector<std::thread> pool;
        for (unsigned th = 0; th < threads; ++th)
            pool.emplace_back([&, th]() {
                for (;;) {
                    const uint32_t r = nextr.fetch_add(1);
                    if (r >= b1) break;
                    jac(r, J[r - b0], bad[th]);
                }
            });
        for (auto& t : pool) t.join();
        for (uint64_t x : bad) D.nonzero_on_witness += x;

        for (uint32_t r = b0; r < b1; ++r) {
            std::vector<KVec> R = std::move(frontier);
            for (auto& jr : J[r - b0]) {
                if (drop[jr.idx] == 2) { ++D.public_rows_dropped; continue; }
                if (drop[jr.idx] == 3) { ++D.skipped_rows; continue; }
                if (jr.nl && jr.g.size() == 1 && jr.g[0].first < W) {
                    const uint32_t col = jr.g[0].first;
                    if (opt.relax_small_domain && !rigid(r, col)) {
                        ++D.membership_rows_dropped;
                        if (relaxed.insert(key(r, col)).second) ++D.relaxed_by_cell[KCellName(r, col)];
                        continue;
                    }
                    ++D.membership_rows_kept;
                }
                ++D.jacobian_rows;
                R.push_back(std::move(jr.g));
            }
            if (on(CL::LU_ACTIVE, r)) {
                for (uint32_t i = 0; i < U_BYTE_LOOKUPS; ++i) R.push_back(KVec{{static_cast<uint16_t>(E_BYTES + i), Fp::One()}});
                D.byte_pins += U_BYTE_LOOKUPS;
            }
            if (on(CL::LU_TAB, r)) { R.push_back(KVec{{static_cast<uint16_t>(COL_LU_MULT), Fp::One()}}); ++D.byte_pins; }
            std::vector<uint8_t> state, touched;
            KSolveStep(R, piv_store[r], frontier, state, touched);
            for (uint32_t c = 0; c < W; ++c) {
                if (state[c] != 0) continue;
                if (!touched[c] && !prev_ref[c]) { ++D.free_unread; continue; }
                auto cells = backsub(r, static_cast<uint16_t>(c));
                if (cells.size() <= 1) {
                    ++D.free_single;
                    ++D.free_single_by_cell[stages[CellAuditStage(r, nullptr)].second + " | " + KCellName(r, c)];
                } else {
                    ++D.free_multi;
                    dirs.push_back(std::move(cells));
                }
            }
            std::fill(prev_ref.begin(), prev_ref.end(), 0);
            for (const auto& pv : piv_store[r])
                for (const auto& e : pv.row) if (e.first >= W) prev_ref[e.first - W] = 1;
        }
    }

    // Group the multi-cell directions by shape and try some of each as a real step.
    const UFe beta = NativeCheckBeta();
    std::vector<std::vector<UFe>> aux;
    if (!BuildUnifiedAux(ctrl, T, beta, aux)) return false;
    auto holds_after_step = [&](const std::vector<KernelCell>& cells, bool neg) {
        std::set<uint32_t> rows;
        for (const auto& c : cells) {
            if (on(CL::LU_ACTIVE, c.row) && c.col >= E_BYTES && c.col < E_BYTES + U_BYTE_LOOKUPS) return false;
            if (c.col == COL_LU_MULT) return false;
            rows.insert(c.row);
            if (c.row > 0) rows.insert(c.row - 1);
        }
        for (const auto& c : cells) T[c.col][c.row] = neg ? (T[c.col][c.row] - c.coef) : (T[c.col][c.row] + c.coef);
        bool ok = true;
        std::vector<UFe> cur(U_W), nxt(U_W), acur(U_K), anxt(U_K), c_row(SH.num_ctrl);
        for (uint32_t r : rows) {
            for (uint32_t c = 0; c < U_W; ++c) { cur[c] = B2(T[c][r]); nxt[c] = B2(T[c][r + 1]); }
            for (uint32_t k = 0; k < U_K; ++k) { acur[k] = aux[k][r]; anxt[k] = aux[k][r + 1]; }
            for (uint32_t j = 0; j < SH.num_ctrl; ++j) c_row[j] = B2(ctrl[j][r]);
            EmitAllUnifiedConstraints<UFe>(cur.data(), nxt.data(), acur.data(), anxt.data(), c_row.data(), beta, pub_cx, pub_h160,
                                           [&](const UFe& v) { if (!v.IsZero()) ok = false; });
            if (!ok) break;
        }
        for (const auto& c : cells) T[c.col][c.row] = neg ? (T[c.col][c.row] + c.coef) : (T[c.col][c.row] - c.coef);
        return ok;
    };
    // The row whose RIPEMD-160 output is public: the second hash for P2SH-P2WPKH.
    const uint32_t pin_row = (pub.source_family == SourceFamily::P2SH_P2WPKH ? STAGE_RIPEMD2 : STAGE_RIPEMD) + 80;
    std::map<std::string, size_t> kind_of;
    for (auto& cells : dirs) {
        // Scale: the first relaxed (carry-like) cell moves by one; with none, the last cell does.
        Fp scale = cells.back().coef.Inv();
        for (const auto& c : cells) if (relaxed.count(key(c.row, c.col))) { scale = c.coef.Inv(); break; }
        for (auto& c : cells) c.coef = c.coef * scale;
        const uint32_t end_row = cells.back().row;
        std::string shape;
        bool tp = false, tb = false, tpo = false;
        for (const auto& c : cells) {
            shape += "(" + std::to_string(static_cast<int64_t>(c.row) - static_cast<int64_t>(end_row)) + " " + KCellName(c.row, c.col) + " " + KCoefStr(c.coef) + ") ";
            if (c.row == STAGE_POSEIDON + 30 && c.col >= P_ST && c.col < P_ST + 4) tp = true;
            if (!SH.p2tr && c.row == pin_row && c.col >= R_BASE + 286 && c.col < R_BASE + 291) tp = true;
            // P2TR: the public value is x of the output key, on the point bus of the pin row.
            if (SH.p2tr && c.row == STAGE_T_PIN && c.col >= COL_BUS_SERP_X && c.col < COL_BUS_SERP_X + 16) tp = true;
            if (c.col < COL_LU_MULT) tb = true;
            if (KBandOfRow(c.row) == KB_P && c.col >= WORK_BASE) tpo = true;
        }
        auto it = kind_of.find(shape);
        if (it == kind_of.end()) {
            it = kind_of.emplace(shape, D.kinds.size()).first;
            D.kinds.emplace_back();
            D.kinds.back().shape = shape;
            D.kinds.back().first_end_row = end_row;
            D.kinds.back().example = cells;
        }
        KernelKind& K = D.kinds[it->second];
        ++K.count;
        K.last_end_row = end_row;
        ++K.by_stage[stages[CellAuditStage(end_row, nullptr)].second];
        K.touches_public = K.touches_public || tp;
        K.touches_bus = K.touches_bus || tb;
        K.touches_poseidon = K.touches_poseidon || tpo;
        if (K.tried < opt.max_instances) {
            ++K.tried;
            if (holds_after_step(cells, false) || holds_after_step(cells, true)) ++K.realised;
        }
    }
    return true;
}

bool ReplayProofChallenges(const UnifiedSeedPublicInputs& pub, std::span<const uint8_t> proof, ProofChallenges& out)
{
    DecodedPublicContext ctx{};
    std::string why;
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) return false;
    const EngineParams P = MakeUnifiedEngineParams(pub.source_family);
    const AirCallbacks air = MakeUnifiedAir(pub, ctx QSAVE_TESTONLY_ARG(false));
    out.logN = P.logN; out.logB = P.logB; out.q = P.q; out.R = P.R; out.chunk_blind = ustark::USTARK_CHUNK_BLIND;
    return ustark::ReplayChallenges_TESTONLY(P, air, proof, out.z, out.gamma, out.positions);
}

UnifiedSeedProofResult ProveVariantCapture(std::span<const uint8_t> seed64, const UnifiedSeedPublicInputs& pub,
                                           const ProveVariant& v, std::vector<Fp>& tail0)
{
    UnifiedSeedProofResult out{};
    DecodedPublicContext ctx{};
    if (!DecodeAndValidatePublicInputs(pub, ctx, out.error)) return out;
    Trace T;
    if (!BuildUnifiedWitness(seed64, pub, ctx, T, out.error)) return out;
    uint8_t rand_seed[32];
    DeriveMaskSeed(seed64, v.entropy, pub, rand_seed);
    EngineParams P = MakeUnifiedEngineParams(pub.source_family);
    if (v.q != 0) P.q = v.q;
    const AirCallbacks air = MakeUnifiedAir(pub, ctx QSAVE_TESTONLY_ARG(v.clause2_only));
    ProveResult pr = ustark::ProveUnifiedCapture_TESTONLY(P, air, std::move(T), rand_seed, &tail0, v.capture_only);
    out.prove_seconds = pr.prove_seconds;
    if (!pr.ok) { out.error = pr.error; return out; }
    out.proof_bytes = pr.proof.size();
    out.proof = std::move(pr.proof);
    out.ok = true;
    return out;
}

bool ReplayVariantChallenges(const UnifiedSeedPublicInputs& pub, std::span<const uint8_t> proof,
                             const ProveVariant& v, ProofChallenges& out)
{
    DecodedPublicContext ctx{};
    std::string why;
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) return false;
    EngineParams P = MakeUnifiedEngineParams(pub.source_family);
    if (v.q != 0) P.q = v.q;
    const AirCallbacks air = MakeUnifiedAir(pub, ctx QSAVE_TESTONLY_ARG(v.clause2_only));
    out.logN = P.logN; out.logB = P.logB; out.q = P.q; out.R = P.R; out.chunk_blind = ustark::USTARK_CHUNK_BLIND;
    return ustark::ReplayChallenges_TESTONLY(P, air, proof, out.z, out.gamma, out.positions);
}

bool VerifyVariant(std::span<const uint8_t> proof, const UnifiedSeedPublicInputs& pub, const ProveVariant& v, std::string& why)
{
    if (!ValidateUnifiedProofEnvelope(proof)) { why = "invalid unified proof envelope or exceeds the size cap"; return false; }
    DecodedPublicContext ctx{};
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) return false;
    EngineParams P = MakeUnifiedEngineParams(pub.source_family);
    if (v.q != 0) P.q = v.q;
    const AirCallbacks air = MakeUnifiedAir(pub, ctx QSAVE_TESTONLY_ARG(v.clause2_only));
    return ustark::VerifyUnified(P, air, proof, why);
}

bool VerifyControlsEquivalence(const UnifiedSeedPublicInputs& pub, const ustark::Fe& z,
                               size_t& num_ctrl_out, size_t& mismatches_out)
{
    DecodedPublicContext ctx{};
    std::string why;
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) return false;
    const Shape shape = ShapeOf(pub.source_family);
    num_ctrl_out = shape.num_ctrl;
    mismatches_out = 0;

    // 1. New direct barycentric evaluation.
    std::vector<Fe> fast_z;
    if (!EvalUnifiedControlsAtZ(pub, ctx QSAVE_TESTONLY_ARG(false), z, fast_z) || fast_z.size() != shape.num_ctrl) {
        return false;
    }

    // 2. Old reference: BuildUnifiedControls + INTT + Horner at z.
    std::vector<std::vector<Fp>> ctrl_c;
    BuildUnifiedControls(pub, ctx QSAVE_TESTONLY_ARG(false), ctrl_c);
    if (ctrl_c.size() != shape.num_ctrl) return false;
    const Fp wN = Fp::RootOfUnity(shape.N);
    std::vector<Fe> zp(shape.N);
    zp[0] = Fe::One();
    for (size_t k = 1; k < shape.N; ++k) zp[k] = zp[k - 1] * z;
    for (size_t c = 0; c < shape.num_ctrl; ++c) {
        stark::INTT(ctrl_c[c], wN);
        Fe ref = Fe::Zero();
        for (size_t k = 0; k < shape.N; ++k) ref = ref + detail::MulF(zp[k], ctrl_c[c][k]);
        if (!(ref == fast_z[c])) ++mismatches_out;
    }
    return mismatches_out == 0;
}

// Checks of the direct control evaluation.
// These three hand the raw pieces to the test, which does the mathematics itself.

bool ControlColumns(const UnifiedSeedPublicInputs& pub, bool without_cx_check,
                    std::vector<std::vector<stark::Fp>>& cols, uint32_t& active_end)
{
    DecodedPublicContext ctx{};
    std::string why;
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) return false;
    active_end = ShapeOf(pub.source_family).active_end;
    BuildUnifiedControls(pub, ctx QSAVE_TESTONLY_ARG(without_cx_check), cols);
    return true;
}

int ControlsAtZ(const UnifiedSeedPublicInputs& pub, bool without_cx_check, const ustark::Fe& z,
                std::vector<ustark::Fe>& out)
{
    DecodedPublicContext ctx{};
    std::string why;
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) return -1;
    return EvalUnifiedControlsAtZ(pub, ctx QSAVE_TESTONLY_ARG(without_cx_check), z, out) ? 1 : 0;
}

bool AuditControlVisits(const UnifiedSeedPublicInputs& pub, bool without_cx_check, ControlVisitAudit& A)
{
    DecodedPublicContext ctx{};
    std::string why;
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) return false;
    const Shape shape = ShapeOf(pub.source_family);
    A = ControlVisitAudit{};
    A.N = shape.N; A.active_end = shape.active_end; A.num_ctrl = shape.num_ctrl;
    A.range_end.assign(shape.num_ctrl, 0);
    // The assigning builder's columns; every visit subtracts what the evaluator would add
    // for it, so the columns end as all zero exactly when "assign" and "accumulate" agree
    // on every cell of every row, the rows after active_end included.
    std::vector<std::vector<Fp>> D;
    BuildUnifiedControls(pub, ctx QSAVE_TESTONLY_ARG(without_cx_check), D);
    for (uint32_t j = 0; j < shape.num_ctrl; ++j)
        for (uint32_t r = shape.active_end + 1; r < shape.N; ++r)
            if (!D[j][r].IsZero()) ++A.nonzero_after_end;
    // 0 untouched, 1 written by a point visit, 2 inside a range, 3 inside a range and cleared.
    std::vector<std::vector<uint8_t>> st(shape.num_ctrl, std::vector<uint8_t>(shape.N, 0));
    std::vector<uint8_t> has_range(shape.num_ctrl, 0);
    auto note = [&](const char* what, uint32_t col, uint32_t r) {
        if (A.first.empty()) A.first = std::string(what) + " col=" + std::to_string(col) + " row=" + std::to_string(r);
    };
    auto in_bounds = [&](const char* what, uint32_t col, uint32_t r) {
        if (col >= shape.num_ctrl) { ++A.n_out_of_cols; note(what, col, r); return false; }
        if (r >= shape.N) { ++A.n_out_of_rows; note(what, col, r); return false; }
        // The evaluator's table of basis values has active_end + 1 entries.
        if (r > shape.active_end) { ++A.n_out_of_rows; note(what, col, r); }
        return true;
    };
    auto point = [&](const char* what, uint32_t col, uint32_t r, Fp v) {
        if (!in_bounds(what, col, r)) return;
        if (st[col][r] != 0) { ++A.n_double; note(what, col, r); }
        st[col][r] = 1;
        if (v.IsZero()) ++A.n_zero_value;
        D[col][r] = D[col][r] - v;
    };
    VisitUnifiedControls(
        pub, ctx QSAVE_TESTONLY_ARG(without_cx_check),
        [&](uint32_t col, uint32_t r) { ++A.n_set1; point("set1 on a written cell or out of bounds", col, r, Fp::One()); },
        [&](uint32_t col, uint32_t r) {
            ++A.n_clear;
            if (!in_bounds("clear1 out of bounds", col, r)) return;
            if (st[col][r] != 2) { ++A.n_clear_bad; note("clear1 on a cell not set once by a range", col, r); }
            st[col][r] = 3;
            D[col][r] = D[col][r] + Fp::One();
        },
        [&](uint32_t col, uint32_t r, uint64_t v) { ++A.n_setv; point("setV on a written cell or out of bounds", col, r, Fp(v)); },
        [&](uint32_t col, uint32_t r, Fp v) { ++A.n_setfp; point("setFp on a written cell or out of bounds", col, r, v); },
        [&](uint32_t col, uint32_t r_end) {
            ++A.n_range;
            if (col >= shape.num_ctrl) { ++A.n_out_of_cols; note("setRange1 column", col, r_end); return; }
            if (has_range[col]) { ++A.n_range_repeat; note("second setRange1 on a column", col, r_end); }
            has_range[col] = 1;
            A.range_end[col] = r_end;
            if (r_end == shape.active_end) ++A.n_range_to_active_end;
            else if (r_end + 1 == shape.active_end) ++A.n_range_to_hold_end;
            else ++A.n_range_other;
            if (r_end > shape.active_end + 1 || r_end > shape.N) { ++A.n_out_of_rows; note("setRange1 past the table", col, r_end); }
            for (uint32_t r = 0; r < r_end && r < shape.N; ++r) {
                if (st[col][r] != 0) { ++A.n_double; note("setRange1 over a written cell", col, r); }
                st[col][r] = 2;
                D[col][r] = D[col][r] - Fp::One();
            }
        });
    for (uint32_t j = 0; j < shape.num_ctrl; ++j) {
        bool touched = false;
        for (uint32_t r = 0; r < shape.N; ++r) {
            if (!D[j][r].IsZero()) ++A.cells_differ;
            touched = touched || st[j][r] != 0;
        }
        if (!touched) ++A.columns_never_visited;
    }
    return true;
}

} // namespace testonly

#endif // QSAVE_SEEDPROOF_DISHONEST_PROVER

} // namespace QSAVE::seedproof::unified
