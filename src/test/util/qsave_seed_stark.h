// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE seed-derivation second factor — the STK2 proof system.
//
// TEST ONLY. This is the old scaffold core with
// the 64-bit challenge. It has no verifier in the node, and
// it is compiled into the test utility library only: not into
// libbitcoin_consensus, not into libbitcoinkernel, not into bitcoind. It is
// kept for the unit suites that test its own machinery.
//
// A base-field Goldilocks/Poseidon FRI-STARK for the seed-derivation statement
// (bip-qsave-seed-derivation-factor.mediawiki), with the soundness parameters
// of stark/stark_common.h (blowup 128, 27 without-replacement queries, 16-bit
// Fiat-Shamir grinding, non-vacuous final degree bound), built for LARGE
// traces (up to 2^18 rows). Its magic is "STK2".
//
// ===========================  THE STK2 v0x01 AIR  ===========================
//
// Trace: 12 columns x N rows (N a power of two), N/16 blocks of 16 rows.
// EVERY block is a real Poseidon block (no zero-row padding), so the
// constraint-activation domains are PERIODIC and the vanishing polynomials
// have closed forms — this is what makes a 2^18-row prover tractable (a
// per-exempt-point product would be O(LDE x blocks)):
//
//   Z_H(x)    = x^N - 1                          (full trace domain)
//   Z_S(x)    = x^{N/16} - omega^{15N/16}        (rows r == 15 mod 16: every
//                                                 block's LAST row)
//
// Constraint families (composed with Fiat-Shamir coefficients):
//
//   F1  Poseidon round (12 constraints): rows r !== 15 (mod 16):
//         next[j] = MDS(sbox_x7(cur))[j]
//       term = [sum a_j F1_j] * Z_S(x) / Z_H(x)
//
//   F2  Block link (4 constraints): rows r == 15 (mod 16),
//       r != N-1:
//         next[j] = cur[j]   for j = 0..3
//       i.e. each block's output lanes 0-3 feed the NEXT block's input lanes
//       0-3 IN-CIRCUIT (a private carry — no public intermediate values).
//       Columns 4-11 of a block-input row are free: they are the
//       sponge's absorb lanes. term = [sum l_j F2_j] * (x - omega^{N-1}) / Z_S(x)
//
//   F3  Boundary constraints (24, at 4 fixed rows):
//         row 0     cols 4..11 = 0                (secret occupies cols 0-3)
//         row 15    cols 0..3  = Cx               (clause-1 commitment opening)
//         row N-16  cols 4..8  = spk_data[5]      (journal: spent script)
//                   col  9     = spent_amount
//                   col  10    = source_family
//                   col  11    = 0
//         row N-1   cols 0..3  = J                (journal digest, public)
//       term = sum c_k (T_col(x) - expected_k) / (x - omega^{row_k})
//
// Block layout:
//   block 0            commitment opening: input (authority_secret || 0^8),
//                      output Cx  — clause 1's COMMIT opening, in-circuit.
//   blocks 1..B-2      witness sponge: the canonical witness transcript
//                      (wallet_seed, path, leaf_context; 7 bytes/Fp) absorbed 8
//                      lanes per block, zero absorbs once exhausted; the chain
//                      state carries via F2, STARTING FROM Cx (block 0 output).
//   block B-1          journal block: absorbs (spk_data, amount, family, 0)
//                      as PUBLIC boundary-constrained lanes on top of the
//                      private chain state; output J is public.
//
// Transaction binding (clause 3): the 32-byte PPIH binding digest is the FIRST
// transcript absorption (after the domain tag) —
// every challenge, and therefore the whole proof, is valid only for that PPIH.
//
// ============================  STATUS (honest)  =============================
//
// What the CONSENSUS VERIFIER actually proves today (v0x01): knowledge of a
// Poseidon preimage opening the public Cx (block 0), carried through the
// private block-link chain to a journal block whose public lanes
// (spk, amount, family) are boundary-bound, with the PPIH transcript-bound.
// That is a commitment-opening relation plus the link
// machinery the full statement AIR needs — nothing more. The sponge chain
// absorbs whatever the prover puts in the absorb lanes; that an HONEST prover
// absorbs the witness transcript (seed, path, leaf context) is prover
// behaviour, NOT a verifier-enforced fact — the absorb lanes are
// unconstrained.
//
// NOT in-circuit: the computation rules of BOTH clause 1 and clause 2 —
// HKDF-SHA512 from the seed to the authority secret (clause 1!),
// BIP32/HMAC-SHA512 CKD, secp256k1 scalar multiplication, HASH160 and the
// BIP341 tweak (a statement of about 2M constraints). The verifier does NOT prove that
// Cx derives from any seed, nor that any seed controls the spent script.
// Consequence, stated plainly: a custom prover that bypasses the native
// statement gate can produce a proof this verifier ACCEPTS for a self-chosen
// Cx paired with a victim's real script/amount/PPIH — the lane is
// trust-the-prover, not trust-the-math, until the clause-1/2 AIR lands. The
// foreign-seed + victim-script rejection is enforced by the NATIVE statement
// gate in ProveSeedStatement and the statement-core tests, NOT by the
// circuit. There is therefore no lane: no verifier of the node or its
// libraries takes this proof (its adapter is a unit-test double,
// src/test/util/qsave_seedproof_scaffold.h).
//
// The trace length is a per-shape profile constant (2^18 for the production
// shape — the measured ~2M-constraint statement budget — and 2^10 for the
// regtest/unit shape), so the serialized proof length is EXACT and can be
// pinned via a profile's expected_proof_length callback.

#ifndef BITCOIN_TEST_UTIL_QSAVE_SEED_STARK_H
#define BITCOIN_TEST_UTIL_QSAVE_SEED_STARK_H

#include <consensus/qsave/seedproof/statement.h>
#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/poseidon.h>
#include <consensus/qsave/stark/stark_common.h>

#include <cstdint>
#include <span>
#include <vector>

namespace QSAVE::seedproof {

/** Magic bytes identifying an STK2 seed-proof: "STK2". */
static constexpr uint8_t SEED_PROOF_MAGIC[4] = {'S', 'T', 'K', '2'};
static constexpr uint8_t SEED_PROOF_VERSION = 0x01;

//! Soundness profile (stark/stark_common.h): blowup 128 (FRI rate ~1/16 with
//! MAX_CONSTRAINT_DEGREE 8), 27 without-replacement queries, 16-bit grinding.
static constexpr uint32_t SEED_BLOWUP_FACTOR = stark::REQUIRED_BLOWUP_FACTOR;
static constexpr uint32_t SEED_NUM_QUERIES = stark::REQUIRED_NUM_QUERIES;
static constexpr uint32_t SEED_GRINDING_BITS = stark::GRINDING_BITS;
static constexpr uint32_t SEED_NUM_COLUMNS = 12;

//! Trace bounds. The MINIMUM must hold the 3 structural blocks (commitment,
//! >=1 witness, journal); the MAXIMUM is the production seed-statement budget.
static constexpr uint32_t SEED_MIN_TRACE_LENGTH = 64;
static constexpr uint32_t SEED_MAX_TRACE_LENGTH = 1u << 18;

//! The two pinned shapes (profile constants; see seedproof_adapter.cpp).
static constexpr uint32_t SEED_TRACE_LENGTH_PRODUCTION = 1u << 18;
static constexpr uint32_t SEED_TRACE_LENGTH_REGTEST = 1u << 10;

//! Deserialized STK2 proof. Field order == serialized order.
struct SeedStarkProof {
    uint32_t trace_length{0};
    uint32_t num_columns{0};
    uint32_t blowup_factor{0};
    uint32_t num_queries{0};
    uint32_t fri_layers{0};
    uint64_t grinding_nonce{0};

    //! Public journal values (one claim per proof in v0x01).
    std::array<stark::Fp, 4> cx{};                       //!< authority commitment
    std::array<stark::Fp, stark::SPK_FP_COUNT> spk_data{}; //!< encoded spent scriptPubKey
    stark::Fp amount{};                                   //!< spent amount (sats mod p)
    stark::Fp source_family{};                            //!< SourceFamily as a scalar (0..3)
    std::array<stark::Fp, 4> journal_out{};               //!< journal block output J

    std::array<stark::Fp, stark::POSEIDON_CAPACITY> trace_commitment{};
    std::array<stark::Fp, stark::POSEIDON_CAPACITY> constraint_commitment{};
    std::vector<std::vector<stark::Fp>> ood_trace_evals; //!< [2][num_columns]
    std::vector<stark::Fp> ood_constraint_evals;         //!< [1]
    std::vector<std::array<stark::Fp, stark::POSEIDON_CAPACITY>> fri_commitments;
    std::vector<stark::Fp> fri_final_coeffs;
    std::vector<stark::QueryProof> queries;
};

//! Deserialize a binary STK2 proof; validates all pinned parameters (magic,
//! version, columns, blowup, queries, canonical fri_layers, trace bounds) and
//! rejects trailing bytes. Fail-closed on any malformed field.
bool DeserializeSeedProof(std::span<const unsigned char> data, SeedStarkProof& proof);

//! Exact serialized STK2 proof byte length for a trace length — a pure
//! function, because every section is fixed once the trace length is (this is
//! what lets the profile pin a non-null expected_proof_length). Returns
//! 0 for an invalid trace length.
uint64_t SeedProofExactLength(uint32_t trace_length);

//! PRODUCTION WALLET PROVING CODE (not on the consensus path). Prove the
//! seed-derivation statement, bound to `binding32` (the 32-byte PPIH binding
//! digest, SeedProofBindingDigest in seedproof_adapter.h).
//!
//! THE PROVER GATE: refuses (returns empty) unless VerifyStatementNative(pubj,
//! wit) == OK — the foreign-seed + victim-script attack, wrong Cx, wrong path
//! and unbound PPIH are all refused here. (Until clause 2 is arithmetized this
//! gate, not the AIR, carries those negatives; see STATUS above.)
//!
//! Secret handling mirrors stark::ProveMulti: `wit` is consumed read-only; the
//! caller owns and must memory_cleanse its buffers; internal secret-bearing
//! buffers (trace, trace polynomials, witness transcript, derived secret) are
//! cleansed on every return path. Returns the serialized proof, or empty on
//! failure (callers MUST treat empty as a hard error).
//!
//! `trace_length` selects the shape (SEED_TRACE_LENGTH_REGTEST for tests,
//! SEED_TRACE_LENGTH_PRODUCTION for the real lane).
std::vector<unsigned char> ProveSeedStatement(const PublicJournal& pubj,
                                              const PrivateWitness& wit,
                                              std::span<const unsigned char> binding32,
                                              uint32_t trace_length);

//! CONSENSUS VERIFICATION. Verify a deserialized STK2 proof against the public
//! journal values it carries and the 32-byte binding digest. Checks the full
//! Fiat-Shamir transcript, the F1/F2/boundary composition at the OOD point,
//! all Merkle paths, FRI folding + the non-vacuous final degree bound, and the
//! grinding proof-of-work. Pure function of public data; deterministic;
//! fail-closed.
//!
//! The CALLER (seedproof_adapter) must have already cross-checked the proof's
//! public journal values against consensus data: cx == claim commitment_id,
//! spk_data == EncodeScriptPubKey(spent scriptPubKey), amount == spent amount,
//! source_family == the ACTUAL spent script's family.
bool VerifySeedProofCore(const SeedStarkProof& proof,
                         std::span<const unsigned char> binding32);

} // namespace QSAVE::seedproof

#endif // BITCOIN_TEST_UTIL_QSAVE_SEED_STARK_H
