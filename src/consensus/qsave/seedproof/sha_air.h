// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE seed-derivation clause-2: SHA-256 / SHA-512 / HMAC-SHA512 AIR.
//
// In-circuit SHA compression (SHA-256 and SHA-512) and HMAC-SHA512 expressed as
// an AIR (columns + transition/boundary constraints) and proved/verified by the
// STK2 prover/verifier machinery — the SAME Goldilocks/Poseidon FRI stack the
// secp256k1 spike plugs into (blowup 128, 27 without-replacement queries, 16-bit
// grinding, closed-form vanishing polynomials), so the measured cost is directly
// comparable to the secp_air.h and the 2^18 STK2 placeholder measurements.
//
// THIS IS the hash primitive of the clause-2 AIR. Like the secp256k1 spike it is
// NOT wired into the consensus verifier: no IQSAVEVerifier adapter, no auth
// modes, no profile entry, no activation path. Its purpose is to build and
// MEASURE the bulk hash primitive that HKDF, BIP32 CKD, HASH160 and
// the tagged hashes all compose, and to lock it against known-answer
// vectors. SHA-512 is expected to dominate the full statement trace
// (one SHA-512 compression is measured
// at 77,096 R1CS constraints, ~2.54x a SHA-256 compression's 30,328).
//
// =====================  WHAT IS PROVED (honest scope)  ======================
//
// The statement is "digest = SHA(message)" (or the HMAC of a public key/data),
// arithmetized as: the FULL compression rounds of every block — the Sigma0/
// Sigma1/Ch/Maj bitwise functions, the modular additions and the Davies-Meyer
// feed-forward — evaluated in-circuit over bit-decomposed working state, PLUS
// the message-schedule sigma expansion (sigma0/sigma1) validated in-circuit
// against the per-round message words. Round constants K[t], the per-round
// message words W[t] and the block chaining values are PUBLIC control columns
// that the verifier recomputes from the (public) message and evaluates at the
// out-of-domain point itself — they are not committed, exactly as periodic
// columns are handled in production AIRs. The bit-decomposition cost (the term
// that accounts for most of the chain's cost) is fully present, so the
// measurement is the real Goldilocks-STARK cost of the hash core.
//
// This lane proves a PUBLIC-input hash: it locks the gadget against KATs and
// measures it. Moving the message to a private witness (the seed) — which is
// what HKDF and BIP32 CKD need — turns the schedule control columns into committed witness
// columns bound by the sigma recurrence; the round arithmetic below is
// unchanged. This module delivers and measures the arithmetic core.
//
// ==============================  THE AIR  ===================================
//
// Trace: N rows x SHA256_NUM_COLUMNS (or SHA512_NUM_COLUMNS) columns. One block
// (one compression) occupies ROWS_PER_BLOCK rows: row r within a block is round
// r. SHA-256: 64 rounds = 64 rows (a power of two). SHA-512: 80 rounds padded to
// 128 rows/block (rounds 80..127 inert). N = rows_per_block * (#blocks rounded
// up to a power of two); trailing blocks past the real message are inert.
//
// Committed witness columns per row (SHA-256 shape; SHA-512 doubles the word
// columns into lo/hi 32-bit halves and the bit banks to 64 bits):
//   IS[8]  working state a,b,c,d,e,f,g,h ENTERING the round
//   OS[8]  working state LEAVING the round (a',...,h')
//   bit banks for a,b,c,e,f,g          (the words feeding Sigma0/Maj, Sigma1/Ch)
//   bit banks for W[r-2], W[r-15]       (the words feeding the schedule sigmas)
//   carry bits for the round additions (carryA, carryE) and the schedule (carrySig)
//
// Every-row constraints (activation domain Z_H = x^N - 1):
//   booleanity        b*b - b = 0                        for every bit cell
//   recomposition     IS[word] - sum(2^i * bit_i) = 0    (ties bits to the word)
//   round add a'      T1 + T2 - OS[a] - carryA*2^32 = 0  (T1,T2 inline, see .cpp)
//   round add e'      d  + T1 - OS[e] - carryE*2^32 = 0
//   state shift       OS[b..d,f..h] = IS[a..c,e..g]      (register rotation)
// Selector-gated constraints (a PUBLIC 0/1 control column multiplies the term):
//   schedule (sel16)  W[r] = sigma1(W[r-2]) + W[r-7] + sigma0(W[r-15]) + W[r-16]
//   link (selNotLast) next.IS[word] = cur.OS[word]       (chain rounds; OFF at
//                                                         each block's last round)
// Boundary constraints (per real block b, STK2 pattern):
//   row 64b       IS[word] = Hin_b[word]     (block input chaining value; b0 = IV)
//   row 64b+last  OS[word] = Hout_b - Hin_b  (the pre-feed-forward final state)
// The public digest is Hout of the last real block.
//
// Public control columns (verifier-evaluated at the OOD point from public data,
// prover low-degree-extended; NOT committed, NOT queried): K, W, W[r-2], W[r-7],
// W[r-15], W[r-16], sel16, selNotLast (and, for SHA-512, their lo/hi splits and
// selActive for the 80->128 padding). Multiplying a degree-3 round constraint by
// a public selector adds 1 to the constraint degree; max degree stays 4, inside
// the profile's MAX_CONSTRAINT_DEGREE 8, exactly like secp_air's crumb check.
//
// Soundness of the reduction: the working words that undergo bitwise operations
// (a,b,c,e,f,g and the two schedule words) are bit-decomposed and recomposed, so
// every Sigma/Ch/Maj/sigma output is the exact boolean function of the true
// bits; d and h never undergo bitwise work and are range-bounded transitively
// (each is a copy of a decomposed word or the pinned IV). The additions carry
// the FULL unreduced sums (T1,T2 are inline expressions, never reduced to 32
// bits), and reduction happens only where the result word is forced < 2^32 by
// being decomposed next round or pinned by a boundary — so a'/e' are the true
// mod-2^32 values. libbitcoin_crypto (CSHA256/CSHA512/CHMAC_SHA512) is the
// independent ground truth the witness generator and the tests compare against.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_SHA_AIR_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_SHA_AIR_H

#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/stark_common.h>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace QSAVE::seedproof::shaair {

//! Magic bytes identifying a SHA-AIR proof: "STKH" (STK-Hash).
static constexpr uint8_t SHA_PROOF_MAGIC[4] = {'S', 'T', 'K', 'H'};
static constexpr uint8_t SHA_PROOF_VERSION = 0x02; //!< v2: trace masking + FRI randomizer R(X)
static constexpr uint32_t SHA_BLIND_DEGREE = 64;   //!< trace mask degree (>= |S|-1 where |S|<=56)

//! STK2 soundness profile, shared (apples-to-apples with secp_air and the 2^18
//! measurement): blowup 128, 27 without-replacement queries, 16-bit grinding.
static constexpr uint32_t SHA_BLOWUP_FACTOR = stark::REQUIRED_BLOWUP_FACTOR;
static constexpr uint32_t SHA_NUM_QUERIES = stark::REQUIRED_NUM_QUERIES;
static constexpr uint32_t SHA_GRINDING_BITS = stark::GRINDING_BITS;

//! Which hash the AIR instance computes.
enum class ShaVariant : uint8_t {
    SHA256 = 0,
    SHA512 = 1,
};

//! Rows per compression block. SHA-256 = 64 rounds exactly (a power of two);
//! SHA-512 = 80 rounds padded to 128.
static constexpr uint32_t SHA256_ROWS_PER_BLOCK = 64;
static constexpr uint32_t SHA512_ROWS_PER_BLOCK = 128;
static constexpr uint32_t SHA256_ROUNDS = 64;
static constexpr uint32_t SHA512_ROUNDS = 80;

//! Committed column counts (see the .cpp column map: NUM_COLUMNS = 33*HB + 8*WB,
//! HB half-limbs per word, WB word bits). SHA-256 uses 32-bit words; SHA-512
//! uses 64-bit words split into lo/hi halves with 64-bit bit banks.
static constexpr uint32_t SHA256_NUM_COLUMNS = 289; // 33*1 + 8*32
static constexpr uint32_t SHA512_NUM_COLUMNS = 578; // 33*2 + 8*64

static constexpr uint32_t SHA_MIN_TRACE_LENGTH = 1u << 6;   // one SHA-256 block
static constexpr uint32_t SHA_MAX_TRACE_LENGTH = 1u << 16;  // desktop envelope cap

inline uint32_t ShaRowsPerBlock(ShaVariant v)
{
    return v == ShaVariant::SHA256 ? SHA256_ROWS_PER_BLOCK : SHA512_ROWS_PER_BLOCK;
}
inline uint32_t ShaNumColumns(ShaVariant v)
{
    return v == ShaVariant::SHA256 ? SHA256_NUM_COLUMNS : SHA512_NUM_COLUMNS;
}
inline uint32_t ShaDigestBytes(ShaVariant v) { return v == ShaVariant::SHA256 ? 32 : 64; }

//! Deserialized SHA-AIR proof. Field order == serialized order.
struct ShaStarkProof {
    uint8_t variant{0};      //!< ShaVariant
    uint32_t trace_length{0};
    uint32_t num_columns{0};
    uint32_t blowup_factor{0};
    uint32_t num_queries{0};
    uint32_t fri_layers{0};
    uint64_t grinding_nonce{0};

    //! Public journal: the claimed digest (32 bytes for SHA-256, 64 for SHA-512).
    std::vector<unsigned char> digest;

    std::array<stark::Fp, stark::POSEIDON_CAPACITY> trace_commitment{};
    std::array<stark::Fp, stark::POSEIDON_CAPACITY> constraint_commitment{};
    std::vector<std::vector<stark::Fp>> ood_trace_evals; //!< [2][num_columns]
    std::vector<stark::Fp> ood_constraint_evals;         //!< [1]
    std::vector<std::array<stark::Fp, stark::POSEIDON_CAPACITY>> fri_commitments;
    std::vector<stark::Fp> fri_final_coeffs;
    std::vector<stark::QueryProof> queries;
    std::vector<stark::Fp> query_rand_vals;              //!< [num_queries] FRI randomizer R(x_q) openings
};

//! Number of compression blocks a `msg_len`-byte message needs, with the block
//! count rounded UP so trace_length = rows_per_block * blocks is a power of two.
//! Returns 0 if the padded trace would exceed SHA_MAX_TRACE_LENGTH.
uint32_t ShaTraceLength(ShaVariant variant, size_t msg_len);

//! Exact serialized proof byte length for a (variant, trace_length). Pure
//! function; the payload is fixed once those are. 0 for invalid inputs.
uint64_t ShaProofExactLength(ShaVariant variant, uint32_t trace_length);

//! Deserialize; validates all pinned parameters and rejects trailing bytes.
bool DeserializeShaProof(std::span<const unsigned char> data, ShaStarkProof& proof);

//! PROVE (not on the consensus path) that `digest = SHA(message)` for the
//! given variant, bound to `binding32` (the 32-byte PPIH-slot transcript
//! binding, kept for shape parity with secp_air/STK2). On success returns the
//! serialized proof and writes the digest to `digest_out`. Fails closed (empty)
//! on any internal inconsistency, including a failed native evaluation of every
//! AIR constraint over the built trace.
std::vector<unsigned char> ProveSha(ShaVariant variant,
                                    std::span<const unsigned char> message,
                                    std::span<const unsigned char> binding32,
                                    std::vector<unsigned char>& digest_out);

//! TEST-ONLY: unblinded SHA prover (r_c == 0, R == 0) for hiding contrast tests.
std::vector<unsigned char> ProveShaUnblinded_TESTONLY(ShaVariant variant,
                                                      std::span<const unsigned char> message,
                                                      std::span<const unsigned char> binding32,
                                                      std::vector<unsigned char>& digest_out);

//! TEST-ONLY: replay Fiat-Shamir to expose OOD/query points and randomizer openings.
struct ShaOodQueryPoints {
    stark::Fp z{}, z_g{}, omega_trace{}, delta{};
    std::vector<stark::Fp> query_x;
    std::vector<stark::Fp> rand_vals;
    std::vector<stark::Fp> fri_final_coeffs;
};
bool ShaOodQueryPoints_TESTONLY(const ShaStarkProof& proof,
                                std::span<const unsigned char> message,
                                std::span<const unsigned char> binding32,
                                ShaOodQueryPoints& out);

//! PROVE that `mac = HMAC-SHA512(key, data)`. Lays the inner and outer SHA-512
//! compressions of the HMAC into one trace and proves them together. On success
//! returns the serialized proof (variant SHA512) and writes the 64-byte mac to
//! `mac_out`.
std::vector<unsigned char> ProveHmacSha512(std::span<const unsigned char> key,
                                           std::span<const unsigned char> data,
                                           std::span<const unsigned char> binding32,
                                           std::vector<unsigned char>& mac_out);

//! VERIFY a deserialized SHA proof: recomputes the public control columns and
//! boundary values from `message` (the public preimage) and the binding, runs
//! the full Fiat-Shamir replay, the OOD composition identity, Merkle paths, FRI
//! + the final degree bound and grinding, and checks the proof's journal digest
//! equals SHA(message). Deterministic; fail-closed.
bool VerifyShaProofCore(const ShaStarkProof& proof,
                        std::span<const unsigned char> message,
                        std::span<const unsigned char> binding32);

//! VERIFY an HMAC-SHA512 proof against the public (key, data).
bool VerifyHmacSha512ProofCore(const ShaStarkProof& proof,
                               std::span<const unsigned char> key,
                               std::span<const unsigned char> data,
                               std::span<const unsigned char> binding32);

//! Constraint-count statistics for the measurement report (pure function).
struct ShaAirStats {
    uint32_t num_columns;
    uint32_t transition_constraints; //!< all non-boundary constraint instances
    uint32_t boundary_constraints;   //!< per real block (x #blocks at runtime)
    uint32_t max_constraint_degree;
    uint32_t rows_per_block;
};
ShaAirStats GetShaAirStats(ShaVariant variant);

// ============================================================================
// Read-only composition surface for private-input 1-block SHA-256 (Leaf STARK).
// Calls sha_air's EmitConstraints VERBATIM with committed W schedule words.
// ============================================================================
uint32_t Sha256NumTransitionConstraints();
const uint32_t* Sha256RoundConstants();
const uint32_t* Sha256Iv();
bool Sha256BuildSingleBlockTrace(std::span<const unsigned char> msg, uint32_t target_rows,
                                 std::vector<std::vector<stark::Fp>>& trace_289,
                                 std::vector<uint32_t>& w_sched_64,
                                 std::array<unsigned char, 32>& digest_out);
stark::Fp Sha256EvalPrivateTransitionComposition(const stark::Fp* cur_289, const stark::Fp* nxt_8,
                                                 stark::Fp k_ctrl, stark::Fp w_cur, stark::Fp w_m2,
                                                 stark::Fp w_m7, stark::Fp w_m15, stark::Fp w_m16,
                                                 stark::Fp sel_active, stark::Fp sel_sched,
                                                 stark::Fp sel_notlast, const stark::Fp* tc);

} // namespace QSAVE::seedproof::shaair

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_SHA_AIR_H
