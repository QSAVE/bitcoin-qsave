// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_QSAVE_STARK_COMMON_H
#define BITCOIN_CONSENSUS_QSAVE_STARK_COMMON_H

#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/ntt.h>
#include <consensus/qsave/stark/poseidon.h>
#include <span.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <vector>

// QSAVE: the STARK building blocks the seed-proof AIR modules
// (consensus/qsave/seedproof/) share: FRI parameters and helpers, the query
// opening structures, the Poseidon block hashes, polynomial evaluation and the
// scriptPubKey field encoding.

namespace QSAVE::stark {

/**
 * Constants shared between verifier and prover.
 * These define the AIR structure and proof format.
 * POSEIDON_CAPACITY and POSEIDON_WIDTH are defined in poseidon.h (included above).
 */
static constexpr uint32_t ROWS_PER_BLOCK = 16;       // Poseidon hash block size
static constexpr uint32_t SPK_FP_COUNT = 5;          // Fp elements per encoded scriptPubKey

// QSAVE: each proof format's reader does its own bounds-checked byte I/O.

/** Shared STARK parameters. */
// QSAVE (FRI soundness): blowup 128 gives FRI rate
// (MAX_CONSTRAINT_DEGREE/blowup ~= 8/128 = 1/16). On top of the per-query
// soundness there are: a 128-bit wide-reduced
// Fiat-Shamir challenge (bias <= ~2^-64), query positions sampled WITHOUT
// replacement, and a GRINDING_BITS proof-of-work nonce that adds
// GRINDING_BITS bits to the Fiat-Shamir soundness.
// Blowup 128 and 27 without-replacement queries give a rate of 1/16 before the
// 16-bit grinding contribution.
static constexpr uint32_t REQUIRED_BLOWUP_FACTOR = 128;
static constexpr uint32_t REQUIRED_NUM_QUERIES = 27;
//! Fiat-Shamir grinding proof-of-work: the post-FRI transcript (with the proof's
//! grinding_nonce absorbed) must squeeze a digest with >= GRINDING_BITS leading
//! zero bits. The prover must do ~2^GRINDING_BITS work to find such a nonce, so
//! this adds GRINDING_BITS bits to the cost of grinding a favourable transcript.
static constexpr uint32_t GRINDING_BITS = 16;
static constexpr uint64_t COSET_SHIFT = 7; // Fp::GENERATOR, coset for LDE
static constexpr uint32_t MAX_SPK_LEN = 34;    // Max scriptPubKey bytes (P2TR/P2WSH = 34)
static constexpr uint32_t SPK_BYTES_PER_FP = 7; // Payload bytes per Fp element (< 2^56 < MODULUS)

/**
 * Encode a scriptPubKey into SPK_FP_COUNT Goldilocks Fp elements.
 *
 * Format: [1-byte length][spk bytes][zero padding] packed at SPK_BYTES_PER_FP bytes per Fp.
 * Total payload capacity: SPK_FP_COUNT * SPK_BYTES_PER_FP = 35 bytes = 1 len + 34 data.
 *
 * @param[in]  spk  Raw scriptPubKey bytes (max MAX_SPK_LEN bytes).
 * @param[out] out  Encoded field elements.
 * @return true if encoding succeeded (spk.size() <= MAX_SPK_LEN).
 */
inline bool EncodeScriptPubKey(std::span<const unsigned char> spk,
                               std::array<Fp, SPK_FP_COUNT>& out)
{
    if (spk.size() > MAX_SPK_LEN) return false;

    // Build the payload: [length_byte][spk_bytes][zero_padding]
    constexpr size_t PAYLOAD_SIZE = SPK_FP_COUNT * SPK_BYTES_PER_FP; // 35
    unsigned char payload[PAYLOAD_SIZE]{};
    payload[0] = static_cast<unsigned char>(spk.size());
    if (!spk.empty()) {
        std::memcpy(payload + 1, spk.data(), spk.size());
    }

    // Pack into Fp elements, 7 bytes each (little-endian)
    for (uint32_t i = 0; i < SPK_FP_COUNT; i++) {
        uint64_t val = 0;
        for (int b = SPK_BYTES_PER_FP - 1; b >= 0; b--) {
            val = (val << 8) | payload[i * SPK_BYTES_PER_FP + b];
        }
        // val < 2^56, which is well below MODULUS = 2^64 - 2^32 + 1
        out[i] = Fp::FromRaw(val);
    }
    return true;
}

/**
 * AIR constraint: hash of a Poseidon block.
 * Applies one round of Poseidon (ROWS_PER_BLOCK - 1 rounds of f = MDS(Sbox_x7)),
 * then returns the first 4 field elements of the state.
 *
 * This function must be identical in both the verifier and prover.
 * Any divergence is a consensus bug.
 */
inline std::array<Fp, 4> TraceHash(const std::array<Fp, POSEIDON_WIDTH>& input)
{
    static const auto mds = LoadMDSMatrix();
    std::array<Fp, POSEIDON_WIDTH> state = input;
    for (uint32_t r = 0; r < ROWS_PER_BLOCK - 1; r++) {
        // S-box (x^7) on all elements
        for (int i = 0; i < POSEIDON_WIDTH; i++) {
            state[i] = state[i].PowSeven();
        }
        // MDS matrix multiplication
        ApplyMDS(state, mds);
    }
    return {state[0], state[1], state[2], state[3]};
}

//! v0x07 domain tags for TraceHashV2 (one per statement-commitment block kind).
enum class BlockTag : uint8_t {
    CX = 1,          // input_len 4  (secret)
    KEY = 2,         // input_len 8  (Cx || path)
    OUT_COMMIT = 3,  // input_len 9  (key || spk_encoded)
    AMOUNT = 4,      // input_len 5  (out_commit || amount)
    BINDING = 5,     // input_len 4*num_outputs (amount_commits packed)
};

/**
 * TraceHashV2 = QSAVE-Poseidon-C12: domain/length-tagged
 * single-permutation compression over the standard-schedule PoseidonPermute
 * (4F/22P/4F with ARC round constants and partial rounds — unlike the
 * constant-free TraceHash above, which is multiplicatively equivariant
 * under 6th roots of unity and maps 0 -> 0). No code in the node calls it;
 * the Poseidon unit tests do.
 *
 * Tag rule: the tag is ADDED
 * into capacity column 11 — state[11] += Fp(256*block_tag + input_len) — NOT
 * assigned, because the 3-claim BINDING block's 12-element input occupies
 * col 11. This mirrors the length-in-capacity rule of PoseidonHash
 * (poseidon.h). (256*tag + input_len) is injective over the used domain:
 * tags are 1..5 and every input_len <= 12 < 256.
 *
 * PRECONDITION: the caller places the block input in cols 0..input_len-1 and
 * zeros in cols input_len..11 (matching the AIR row-0 layout).
 *
 * This function must be identical in both the verifier and prover.
 * Any divergence is a consensus bug.
 */
inline std::array<Fp, 4> TraceHashV2(const std::array<Fp, POSEIDON_WIDTH>& input,
                                     BlockTag block_tag, uint32_t input_len)
{
    std::array<Fp, POSEIDON_WIDTH> state = input;
    state[POSEIDON_WIDTH - 1] =
        state[POSEIDON_WIDTH - 1] +
        Fp(256 * static_cast<uint64_t>(block_tag) + input_len);
    PoseidonPermute(state);
    return {state[0], state[1], state[2], state[3]};
}

/**
 * Evaluate a polynomial at a point using Horner's method.
 * coeffs[i] is the coefficient of x^i (i.e., little-endian order).
 */
inline Fp EvaluatePolynomial(const std::vector<Fp>& coeffs, Fp x)
{
    if (coeffs.empty()) return Fp::Zero();
    Fp result = coeffs.back();
    for (int i = static_cast<int>(coeffs.size()) - 2; i >= 0; i--) {
        result = result * x + coeffs[i];
    }
    return result;
}

// ============================================================================
// v0x07 AIR: 32-row Poseidon-round blocks with periodic
// round-constant/selector polynomials.
//
// Block layout: row 0 = TraceHashV2 pre-permutation state
// (block input with the col-11 tag already added); rows 1..29 = state BEFORE
// round r of PoseidonPermute (row r+1 = round r applied to row r); row 30 =
// permutation output (digest = cols 0-3); row 31 = deterministic zero filler.
// Rows 30 and 31 are transition-exempt on both sides. Block starts are
// multiples of 32, so row mod 32 equals the row's position in its block.
// ============================================================================

//! v0x07 rows per statement block.
static constexpr uint32_t ROWS_PER_BLOCK_V07 = 32;

//! Round constant for column `col` at AIR row `row_in_block`: rows 0..29 map
//! to the PoseidonPermute 4F/22P/4F schedule (ARC on ALL columns every round,
//! including partial rounds); rows 30 and 31 return Fp::Zero(). The 30/31
//! values are soundness-irrelevant (both rows are transition-exempt) but MUST
//! be zero on both sides so the composition polynomial is identical
//! bit-for-bit between prover and verifier.
inline Fp PeriodicRoundConstant(uint32_t row_in_block, uint32_t col)
{
    if (row_in_block >= static_cast<uint32_t>(POSEIDON_TOTAL_ROUNDS)) return Fp::Zero(); // rows 30, 31
    return Fp::FromRaw(ROUND_CONSTANTS_RAW[row_in_block * POSEIDON_WIDTH + col]);
}

//! 1 for full-round rows (0..3, 26..29); 0 for partial rows (4..25) and the
//! exempt rows 30, 31.
inline Fp PeriodicFullRoundSelector(uint32_t row_in_block)
{
    const uint32_t half_full = static_cast<uint32_t>(POSEIDON_HALF_FULL);                    // 4
    const uint32_t partial_end = half_full + static_cast<uint32_t>(POSEIDON_PARTIAL_ROUNDS); // 26
    const uint32_t total = static_cast<uint32_t>(POSEIDON_TOTAL_ROUNDS);                     // 30
    const bool full = (row_in_block < half_full) || (row_in_block >= partial_end && row_in_block < total);
    return full ? Fp::One() : Fp::Zero();
}

//! Evaluate the period-32 public round-constant polynomial for `col` at point
//! x over a trace of length `trace_length` (power of two, >= 32 for every
//! accepted v0x07 geometry). ONE coefficient set serves every trace length:
//! Fp::RootOfUnity(n) = GENERATOR^((p-1)/n), hence RootOfUnity(N)^(N/32) ==
//! RootOfUnity(32) EXACTLY for every power-of-two N >= 32, so y = x^(N/32)
//! maps the trace-domain point omega_N^i onto omega_32^(i mod 32) and the
//! polynomial reproduces the round constant of the row's position in its
//! block. Degree as a polynomial in x: <= 31N/32 (inner degree <= 31).
inline Fp EvaluatePeriodicRC(uint32_t col, Fp x, uint32_t trace_length)
{
    static const std::array<std::vector<Fp>, POSEIDON_WIDTH> coeffs = [] {
        std::array<std::vector<Fp>, POSEIDON_WIDTH> out;
        const Fp omega32 = Fp::RootOfUnity(ROWS_PER_BLOCK_V07);
        for (uint32_t c = 0; c < static_cast<uint32_t>(POSEIDON_WIDTH); c++) {
            std::vector<Fp> seq(ROWS_PER_BLOCK_V07);
            for (uint32_t r = 0; r < ROWS_PER_BLOCK_V07; r++) seq[r] = PeriodicRoundConstant(r, c);
            INTT(seq, omega32);
            out[c] = std::move(seq);
        }
        return out;
    }();
    const Fp y = x.Pow(trace_length / ROWS_PER_BLOCK_V07);
    return EvaluatePolynomial(coeffs[col], y);
}

//! Evaluate the period-32 full/partial selector polynomial at x (same
//! y = x^(N/32) mapping as EvaluatePeriodicRC).
inline Fp EvaluatePeriodicSelector(Fp x, uint32_t trace_length)
{
    static const std::vector<Fp> sel_coeffs = [] {
        std::vector<Fp> seq(ROWS_PER_BLOCK_V07);
        for (uint32_t r = 0; r < ROWS_PER_BLOCK_V07; r++) seq[r] = PeriodicFullRoundSelector(r);
        INTT(seq, Fp::RootOfUnity(ROWS_PER_BLOCK_V07));
        return seq;
    }();
    const Fp y = x.Pow(trace_length / ROWS_PER_BLOCK_V07);
    return EvaluatePolynomial(sel_coeffs, y);
}

//! v0x07 shared transition evaluation at point x over a trace of length
//! trace_length: out[k] = next[k] - Sum_j MDS[k][j]*t_j(x) with
//!   a_j = cur[j] + RC_j(x)
//!   t_0 = a_0^7                                  (element 0 ALWAYS S-boxed)
//!   t_j = sel(x)*a_j^7 + (1 - sel(x))*a_j        (j = 1..11)
//! -- exactly PoseidonPermute's ARC-all -> S-box -> MDS round order (full
//! rounds S-box every element; partial rounds element 0 only). Total function:
//! defined at every x, including exempt rows; exemption is handled ONLY by the
//! caller's vanishing structure, never by branching in here. This ONE inline
//! body is evaluated by the prover at every LDE point and by the verifier at
//! the OOD point z, so the two sides cannot diverge (any divergence is a
//! consensus bug). No precomputed RC-LDE table is
//! permitted: a second evaluation path is a consensus-divergence surface.
inline std::array<Fp, POSEIDON_WIDTH> EvaluateV07TransitionConstraints(
    const std::array<Fp, POSEIDON_WIDTH>& cur,
    const std::array<Fp, POSEIDON_WIDTH>& next,
    Fp x, uint32_t trace_length)
{
    static const auto mds = LoadMDSMatrix();

    const Fp sel = EvaluatePeriodicSelector(x, trace_length);
    const Fp one_minus_sel = Fp::One() - sel;

    std::array<Fp, POSEIDON_WIDTH> t;
    for (int j = 0; j < POSEIDON_WIDTH; j++) {
        const Fp a = cur[j] + EvaluatePeriodicRC(static_cast<uint32_t>(j), x, trace_length);
        const Fp a7 = a.PowSeven();
        t[j] = (j == 0) ? a7 : (sel * a7 + one_minus_sel * a);
    }

    std::array<Fp, POSEIDON_WIDTH> out;
    for (int k = 0; k < POSEIDON_WIDTH; k++) {
        Fp acc = Fp::Zero();
        for (int j = 0; j < POSEIDON_WIDTH; j++) {
            acc = acc + mds[k * POSEIDON_WIDTH + j] * t[j];
        }
        out[k] = next[k] - acc;
    }
    return out;
}

/**
 * Merkle authentication path: a sequence of sibling digests from leaf to root.
 * Used in FRI and trace/constraint commitments.
 */
struct MerklePath {
    std::vector<std::array<Fp, POSEIDON_CAPACITY>> siblings;
};

/** Single FRI layer query data: value, sibling, and Merkle auth path. */
struct FriQueryLayer {
    Fp value;
    Fp sibling_value;
    MerklePath path;
};

/** Query proof for a single query index. */
struct QueryProof {
    /** Trace polynomial evaluations at this query point (one per column). */
    std::vector<Fp> trace_values;
    /** Merkle auth path for trace commitment. */
    MerklePath trace_path;

    /** Constraint composition polynomial evaluation at this query point. */
    Fp constraint_value;
    /** Merkle auth path for constraint commitment. */
    MerklePath constraint_path;

    /** FRI folding chain: one entry per FRI layer. */
    std::vector<FriQueryLayer> fri_layers;
};

/**
 * QSAVE (FRI soundness): an upper bound on the DEEP-composition degree as a
 * multiple of the trace length. The Poseidon AIR uses an x^7 S-box, so the
 * constraint composition has degree ~6-7*trace_len; 8 bounds it with margin. The
 * FRI rate is MAX_CONSTRAINT_DEGREE / blowup_factor, and the final low-degree bound
 * is MAX_CONSTRAINT_DEGREE * final_domain / blowup_factor. Increasing the blowup
 * relative to this constant lowers the rate and raises FRI soundness.
 * This constant is the shared code-level degree/rate bound used by both
 * prover and verifier.
 */
static constexpr uint32_t MAX_CONSTRAINT_DEGREE = 8;

/**
 * Shared final-FRI domain and degree-bound helpers.
 *
 * QSAVE: the prover and verifier must not carry independent
 * edge-case rules for the final polynomial length. A degenerate zero-length
 * bound is invalid; callers fail closed instead of clamping on one side and
 * rejecting on the other.
 */
inline bool FinalFriDomainSize(uint32_t lde_size, uint32_t fri_layers, uint32_t& final_domain)
{
    final_domain = lde_size;
    for (uint32_t i = 0; i < fri_layers; ++i) {
        final_domain /= 2;
    }
    return final_domain != 0;
}

inline bool FinalFriPolynomialLength(uint32_t final_domain, uint32_t blowup_factor, uint32_t& final_poly_len)
{
    final_poly_len = 0;
    if (final_domain == 0 || blowup_factor == 0) return false;

    const uint64_t numerator = uint64_t{MAX_CONSTRAINT_DEGREE} * final_domain;
    const uint64_t len = numerator / blowup_factor;
    if (len == 0 || len >= final_domain) return false;

    final_poly_len = static_cast<uint32_t>(len);
    return true;
}

}  // namespace QSAVE::stark

#endif  // BITCOIN_CONSENSUS_QSAVE_STARK_COMMON_H
