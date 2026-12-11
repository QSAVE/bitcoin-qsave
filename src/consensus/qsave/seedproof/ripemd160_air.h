// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE seed-derivation clause-2: an in-circuit RIPEMD-160 AIR.
//
// This is the ONE new piece of cryptography the leaf-binding segment needs:
// RIPEMD-160 is the second hash in HASH160 = RIPEMD160(SHA256(serP)), the map
// from a compressed pubkey to a 20-byte P2WPKH witness program. Everything else
// the leaf binding composes is an existing gadget (k*G, serP, SHA-256, the Poseidon C_k); this
// module adds the missing primitive and NOTHING else.
//
// ============================ WHAT IS PROVED =============================
//
// RIPEMD-160 (Dobbertin-Bosselaers-Preneel, 1996) is a Merkle-Damgard hash:
// a 160-bit state (five 32-bit LITTLE-ENDIAN words h0..h4), 512-bit message
// blocks, and a compression of TWO PARALLEL LINES (left + right), each 5 rounds
// x 16 operations (80 ops/line) over its OWN message-order/rotation/constant
// schedule and its own boolean function per round-group; the two lines recombine
// into the new chaining state. The round is
//     T := rol_{s}( A + f(B,C,D) + X[r] + K )  (mod 2^32)  + E
//     (A,B,C,D,E) := (E, T, B, rol_{10}(C), D)
// and after 80 rounds the two lines fold into the digest (see the .cpp combine).
//
// The AIR arithmetizes ONE 512-bit block (all published KAT messages and the
// HASH160 preimage — a 32-byte SHA-256 digest — are <= 55 bytes, so the padded
// message is exactly one block). The round function is bit-decomposed EXACTLY
// like the SHA-256 AIR (sha_air.cpp): booleanity + recomposition tie the
// working words B,C,D and the pre-rotate sum to their bit banks; the boolean f is
// the field polynomial of those bits; the two modular additions carry explicit
// range-checked carry witnesses; the rotations are bit re-indexings. The
// per-round message index / shift / constant / function-group are the RIPEMD-160
// schedules (fixed public control). A native CheckTrace evaluates EVERY
// constraint == 0 and reads the digest out of the combine columns.
//
// GROUND TRUTH: the native oracle is Bitcoin Core's CRIPEMD160 (crypto/ripemd160)
// — a known-correct, battle-tested implementation. The AIR is INDEPENDENT of it
// (its own fixed-register round logic) and is LOCKED to it AND to the published
// RIPEMD-160 KAT set (empty, "a", "abc", "message digest", the a..z string) by
// the tests: the in-circuit gadget must reproduce every vector, which pins the
// round function of both lines, the rotation amounts, the constants and the
// message schedule independently of any composition.
//
// ================================ SCOPE =================================
//
// NATIVE CHECK. The native single-block trace is NROWS rows (not padded to a
// power of two; padding is a concern of the STARK prover declared below). This
// module does not modify any other AIR.
//
// BLINDING (in the STARK prover, not in the native check): in the composed proof
// the RIPEMD-160 message/state bit lanes carry the SECRET pubkey-derived preimage
// (serP -> SHA-256 -> RIPEMD-160) and MUST be masked by DeriveBlindKey/BlindColumn
// exactly like the SHA-256 and k*G secret lanes; the 20-byte HASH160 stays a
// PUBLIC journal field. The native check delivers the vector-locked gadget +
// the tamper-rejection non-vacuity gate.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_RIPEMD160_AIR_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_RIPEMD160_AIR_H

#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/stark_common.h>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace QSAVE::seedproof::ripemd160air {

//! STARK parameters for the single-block RIPEMD-160 AIR (padded 81 -> 128 rows).
static constexpr uint8_t RIPEMD160_PROOF_MAGIC[4] = {'S', 'T', 'K', 'R'};
static constexpr uint8_t RIPEMD160_PROOF_VERSION = 0x01;
static constexpr uint32_t RIPEMD160_TRACE_LENGTH = 128;
static constexpr uint32_t RIPEMD160_NUM_COLUMNS = 296;
static constexpr uint32_t RIPEMD160_NUM_CTRL = 61;
static constexpr uint32_t RIPEMD160_MSG_BASE = 270;  //!< X[0..15] LE32 message words
static constexpr uint32_t RIPEMD160_DIG_BASE = 286;  //!< dcol[0..4] LE32 digest words (row 80)
static constexpr uint32_t RIPEMD160_COMBINE_ROW = 80;
static constexpr uint32_t RIPEMD160_BLIND_DEGREE = 64;
static constexpr uint32_t RIPEMD160_BLOWUP_FACTOR = stark::REQUIRED_BLOWUP_FACTOR;
static constexpr uint32_t RIPEMD160_NUM_QUERIES = stark::REQUIRED_NUM_QUERIES;
static constexpr uint32_t RIPEMD160_GRINDING_BITS = stark::GRINDING_BITS;

//! The oracle: RIPEMD-160(msg) via Bitcoin Core's CRIPEMD160 (known-correct
//! ground truth). Arbitrary length. Used to cross-lock the in-circuit AIR.
std::array<unsigned char, 20> Ripemd160Oracle(std::span<const unsigned char> msg);

//! Shape of the single-block RIPEMD-160 AIR (design-derived, pure function).
struct Ripemd160AirShape {
    uint32_t rows;      //!< 81: round rows 0..79 + the final combine row 80.
    uint32_t columns;   //!< the per-row committed-witness width (see the .cpp map).
    uint32_t round_rows;//!< 80 (the two lines' 80 operations, one per row).
};
Ripemd160AirShape GetRipemd160AirShape();

//! Result of the native (ms-level) RIPEMD-160 AIR CheckTrace over one block.
struct Ripemd160AirResult {
    bool built{false};              //!< msg <= 55 bytes and the trace was constructed
    bool check_passed{false};       //!< native CheckTrace: EVERY AIR constraint == 0
    bool digest_matches_oracle{false}; //!< the read-out digest == Ripemd160Oracle(msg)
    std::array<unsigned char, 20> digest{}; //!< the 20-byte digest read from the combine columns
    uint32_t rows{0};
    uint32_t columns{0};
};

//! Build the single-block RIPEMD-160 AIR trace for `msg` (<= 55 bytes: padded to
//! exactly one 512-bit block) and run the native CheckTrace. `check_passed &&
//! digest_matches_oracle` is the native-green + vector-lock condition. Fail-closed
//! (built=false) for msg > 55 bytes.
Ripemd160AirResult Ripemd160AirNativeCheck(std::span<const unsigned char> msg);

//! Non-vacuity gate ("never a false green"): build a VALID single-block trace for
//! `msg`, increment the single cell (`tamper_col`, `tamper_row`), and re-run
//! CheckTrace. Returns true iff CheckTrace REJECTS the tampered trace (the
//! expected result). Fail-closed / returns false on bad args or msg > 55 bytes.
bool Ripemd160AirTamperRejected(std::span<const unsigned char> msg,
                                uint32_t tamper_col, uint32_t tamper_row);

// ============================================================================
// Perfect-ZK STARK prover & verifier for single-block RIPEMD-160 (private msg,
// public 20-byte digest). Trace masking (B=64 on all 296 cols) + FRI
// randomizer R(X) of degree < 8*128 = 1024 committed in constraint_tree.
// ============================================================================

//! Reusable AIR building blocks (also called verbatim by the composite Leaf STARK).
uint32_t Ripemd160NumTransitionConstraints();
bool Ripemd160BuildPaddedTrace(std::span<const unsigned char> msg, uint32_t target_rows,
                               std::vector<std::vector<stark::Fp>>& trace_cols,
                               std::array<unsigned char, 20>& digest_out);
void Ripemd160BuildControls(uint32_t target_rows, std::vector<std::vector<stark::Fp>>& ctrl_cols);
stark::Fp Ripemd160EvalTransitionComposition(const stark::Fp* cur, const stark::Fp* nxt,
                                             const stark::Fp* ctrl, const stark::Fp* tc);

//! PROVE in perfect zero-knowledge that `digest_out = RIPEMD160(msg)` for a PRIVATE
//! `msg` (<= 55 bytes), bound to `binding32`. Public journal is ONLY `digest_out` (20 B).
std::vector<unsigned char> ProveRipemd160Stark(std::span<const unsigned char> msg,
                                               std::span<const unsigned char> binding32,
                                               std::array<unsigned char, 20>& digest_out);

//! VERIFY a serialized RIPEMD-160 STARK proof against the expected public 20-byte digest
//! and `binding32`. Fail-closed; does NOT take `msg` (private witness).
bool VerifyRipemd160Stark(std::span<const unsigned char> proof_bytes,
                          std::span<const unsigned char> expected_digest20,
                          std::span<const unsigned char> binding32);

//! TEST-ONLY: unblinded prover (r_c == 0, R == 0) for hiding contrast tests.
std::vector<unsigned char> ProveRipemd160StarkUnblinded_TESTONLY(std::span<const unsigned char> msg,
                                                                 std::span<const unsigned char> binding32,
                                                                 std::array<unsigned char, 20>& digest_out);

//! TEST-ONLY: replay Fiat-Shamir to expose OOD/query points and randomizer openings.
struct Ripemd160OodQueryPoints {
    stark::Fp z{}, z_g{}, omega_trace{}, delta{};
    std::vector<stark::Fp> query_x;
    std::vector<stark::Fp> rand_vals;
    std::vector<stark::Fp> fri_final_coeffs;
};
bool Ripemd160OodQueryPoints_TESTONLY(std::span<const unsigned char> proof_bytes,
                                      std::span<const unsigned char> binding32,
                                      Ripemd160OodQueryPoints& out);

} // namespace QSAVE::seedproof::ripemd160air

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_RIPEMD160_AIR_H
