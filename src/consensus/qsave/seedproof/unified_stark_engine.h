// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE Unified Seed Proof: coset-streamed, split-composition, arity-4 FRI STARK
// engine (single row-stacked STARK, <= 650 base columns x <= 2^17 rows).
//
// Parameters (each line states what the code below does; constants are named):
//   - Base field Fp, Goldilocks (p = 2^64 - 2^32 + 1). Challenge field Fe = Fp3 =
//     Fp[v]/(v^3 - 7), about 2^192 elements. Every challenge, the aux columns, the
//     composition, the DEEP quotient and FRI are over Fe.
//   - Constraints have degree <= 4, so the composition quotient Q has degree < 3*N.
//     It is committed as USTARK_NCHUNK = 4 blinded chunks of degree < N (each chunk
//     holds N - USTARK_CHUNK_BLIND coefficients of Q plus blinding), followed by one
//     FRI randomizer polynomial of degree < N: USTARK_NCHUNK + 1 = 5 Fe polynomials,
//     15 base polynomials, in the composition tree.
//   - FRI at rate 1/blowup (1/128), arity 4 with early termination, de-duplicated
//     SHA-256 Merkle multiproofs, 16 grinding bits before the query positions.
//   - Soundness is counted under a proven bound, with grinding counted as zero.
//     At 30 queries and 2^16 rows every Fiat-Shamir
//     round has error at most 2^-102.9 (proximity parameter m = 10); the sum over all
//     rounds is at most 2^-101.6 under the most conservative reading used. At 2^17
//     rows (the P2TR shape) the figures are 2^-101.85 and 2^-100.12.
//   - Coset-streamed LDE commitment (never materializes the full W x M table in RAM).
//   - Hiding: R random tail rows in every trace and aux column (R >= 2*q + 2*USTARK_EXT),
//     random blinding of the composition chunks, and the FRI randomizer. The hypotheses of the
//     argument are checked by test qsave_seedproof_dishonest_tests/
//     spn004_hiding_hypotheses_on_real_proof.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_UNIFIED_STARK_ENGINE_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_UNIFIED_STARK_ENGINE_H

#include <consensus/qsave/stark/field.h>

#include <array>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <vector>

namespace QSAVE::seedproof::ustark {

using stark::Fp;
//! The challenge field: every Fiat-Shamir challenge, the auxiliary columns, the
//! composition, the DEEP quotient and FRI live here. Cubic extension of Goldilocks,
//! about 2^192 elements (the quadratic extension caps the proven
//! soundness near 50 bits whatever the query count).
using Fe = stark::Fp3;
//! Extension degree: one Fe-valued polynomial is committed as USTARK_EXT base polynomials.
static constexpr uint32_t USTARK_EXT = Fe::DEGREE;
using Digest = std::array<uint8_t, 32>;

//! The last byte is the proof format: it changes whenever the proof layout, a parameter
//! or the constraint system changes. 5: SHA-512 feed-forward output words 0..3 are
//! range-checked. 6: the inner hash of an HMAC is held into its outer block
//! and the seed words are range-checked where they are loaded. 7: the
//! constant of the "less than n" checks is 2^256 - n. 8: rows and
//! constraints for the P2SH-P2WPKH shape (one geometry for all shapes). 9: a record whose
//! source profile byte is not 0x01 is refused.
static constexpr uint8_t USTARK_MAGIC[4] = {'Q', 'S', 'P', 0x09};
//! Blinding degree d of the composition split. The composition
//! quotient Q (degree < 3N) is cut into USTARK_NCHUNK pieces of S = N - d
//! coefficients, Q = sum_c X^(cS) H_c, and the prover commits
//!     H'_c = H_c + X^S b_c - b_(c-1),   b_(-1) = b_(NCHUNK-1) = 0,
//! with b_c uniformly random of degree < d. The sum telescopes, so
//! sum_c X^(cS) H'_c = Q still, and each H'_c has degree < N. Opening the chunks at
//! the q query points and at z then shows nothing but Q at those points, provided
//! d >= q + USTARK_EXT.
static constexpr uint32_t USTARK_CHUNK_BLIND = 64;
//! Number of committed composition chunks: 4 * (N - d) >= 3N coefficients cover Q.
static constexpr uint32_t USTARK_NCHUNK = 4;

struct EngineParams {
    uint32_t W{0};      //!< main trace columns (base Fp)
    uint32_t K{0};      //!< aux trace columns (Fe, e.g. LogUp; USTARK_EXT*K base polys)
    uint32_t logN{15};  //!< trace length N = 1 << logN
    uint32_t logB{7};   //!< blowup B = 1 << logB (default 128)
    uint32_t q{30};     //!< FRI queries (proven bound, grinding not counted)
    uint32_t grind{16}; //!< PoW grinding bits (kept; NOT counted toward the security level)
    uint32_t L{4};      //!< arity-4 FRI fold layers (RemLen = N >> (2*L))
    //! Random tail rows of every trace and aux column. Each column is opened at z and
    //! g z (USTARK_EXT base-field equations each) and at the q query points, and each
    //! chunk opening shows Q(x_i), which depends on the column at g x_i as well: q more
    //! equations. Hiding needs R >= 2*q + 2*USTARK_EXT (enforced; 66 at q = 30).
    uint32_t R{72};

    size_t N() const { return size_t{1} << logN; }
    size_t B() const { return size_t{1} << logB; }
    size_t M() const { return N() * B(); }
    size_t RemLen() const { return N() >> (2 * L); }
};

//! Callbacks defining a concrete AIR for the unified STARK engine.
struct AirCallbacks {
    //! Number of public control columns (evaluated by verifier at OOD z, NOT committed).
    uint32_t num_ctrl{0};

    //! Public preamble bytes absorbed into Fiat-Shamir BEFORE any commitment (statement + PPIH).
    std::vector<uint8_t> preamble;

    //! Build the public control columns [num_ctrl][N] (used by the prover, and by the
    //! verifier only when `eval_controls_at_z` is not provided).
    std::function<void(std::vector<std::vector<Fp>>& ctrl_cols)> build_controls;

    //! Optional fast verifier callback: evaluate all `num_ctrl` public control polynomials
    //! directly at the out-of-domain point `z` in Fe (for example via barycentric Lagrange
    //! evaluation over sparse non-zero rows), avoiding allocating [num_ctrl][N] and running
    //! `num_ctrl` full-length INTTs. Must return the exact same Fe
    //! values as INTT + Horner on `build_controls`. Returns false on invalid z (z^N == 1).
    std::function<bool(const Fe& z, std::vector<Fe>& ctrl_z)> eval_controls_at_z;

    //! Build the auxiliary Fe trace [K][N] after main trace commitment, given challenge `beta`.
    //! Last R rows of each aux column are filled with random Fe values by the engine.
    //! Only called by prover when K > 0.
    std::function<bool(const std::vector<std::vector<Fp>>& main_trace, const Fe& beta,
                       std::vector<std::vector<Fe>>& aux_trace)>
        build_aux;

    //! Evaluate the combined constraint composition numerator at a single point `x`
    //! (returns the sum of transition-quotient + boundary-quotient terms at `x`).
    //!   cur[W], nxt[W]: main trace at x and g*x (in Fe; prover passes base Fp lifted to Fe)
    //!   acur[K], anxt[K]: aux trace at x and g*x (in Fe)
    //!   ctrl[num_ctrl]: public control columns at x (in Fe)
    //!   beta: aux/LogUp challenge
    //!   alpha: the Fiat-Shamir constraint-combination challenge itself, drawn after the
    //!          trace and aux commitments. The AIR MUST weight its constraints by
    //!          distinct powers of alpha (for example Horner: acc = acc * alpha + c_i).
    //!          The engine passes the challenge and nothing else: there is no
    //!          weight vector and no entry equal to one.
    //!   x: evaluation point; zh_inv = (x^N - 1)^{-1}
    std::function<Fe(const Fe* cur, const Fe* nxt, const Fe* acur, const Fe* anxt,
                      const Fe* ctrl, const Fe& beta, const Fe& alpha,
                      const Fe& x, const Fe& zh_inv)>
        eval_composition;
};

struct ProveResult {
    bool ok{false};
    std::string error;
    std::vector<uint8_t> proof;
    double prove_seconds{0.0};
};

//! PROVE a statement defined by `P` and `air` over the witness `main_trace` ([W][N]).
//! `rand_seed32` is the caller's secret for the masking randomness (R random tail rows,
//! chunk blinds, FRI randomizer). It must be unpredictable to anyone who sees the proof:
//! derive it from secret witness material, and mix in fresh entropy where there is any.
//! The engine does not use it directly. It keys a PRF with it and derives the mask key
//! from the proof format, every engine parameter, the Fiat-Shamir preamble and the
//! active rows of the trace, so one `rand_seed32` used for two
//! different parameter sets, statements or witnesses gives unrelated masks. Refuses to emit a proof if the
//! composition quotient is not a polynomial of degree < 3*N. The masking cannot be switched off.
ProveResult ProveUnified(const EngineParams& P,
                         const AirCallbacks& air,
                         std::vector<std::vector<Fp>> main_trace,
                         std::span<const uint8_t> rand_seed32);

//! VERIFY a serialized unified STARK proof against `P` and `air`. Fail-closed.
bool VerifyUnified(const EngineParams& P,
                   const AirCallbacks& air,
                   std::span<const uint8_t> proof,
                   std::string& why_out);

} // namespace QSAVE::seedproof::ustark

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_UNIFIED_STARK_ENGINE_H
