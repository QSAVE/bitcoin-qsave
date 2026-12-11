// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE seed-derivation clause-1: the authority-commitment AIR.
//
// This arithmetizes THE KEYSTONE commitment inside the STK2 circuit: it proves
//
//     Cx = COMMIT(secret)
//
// where COMMIT is the standard round-constant Goldilocks/Poseidon SPONGE used by
// the chain (statement.cpp AuthorityCommitment via stark::PoseidonHash, and the
// reference commitment.rs), over an INJECTIVE 8x32-bit packing of the secret;
// `secret` is a PRIVATE witness — it is never written to any public/journal
// column. Only `Cx` is public. With this gadget the
// commitment opening is proven BY THE CIRCUIT (trust-the-math) rather than by a
// trusted native re-derivation.
//
// SCOPE (honest — same discipline as sha_air.h / secp_air.h). This proves
// "Cx is the commitment of a secret the prover holds". To upgrade this to the
// FULL clause-1 property — "Cx is the commitment of the HKDF-derived
// authority_secret of a wallet_seed the prover holds", so `Cx` is proven
// SEED-derived and not merely "some secret opens Cx" — the HKDF-Extract/Expand
// SHA-512 must be arithmetized with the seed as a PRIVATE witness and its
// 32-byte output fed into `secret` here. That composition is hkdf_air; the
// test harness for this file demonstrates the
// end-to-end fixture lock seed -> authority_secret (native HKDF, libcrypto- and
// fixture-locked) -> Cx (proved + STARK-verified here), so the commitment step
// is discharged in-circuit and the join point is exercised against the fixture.
//
// Like sha_air and secp_air this is a MEASUREMENT + LOCK gadget: no IQSAVEVerifier adapter, no
// auth modes, no profile entry, no activation path; stark/ and verify.cpp are
// untouched. It runs in the SAME Goldilocks/Poseidon FRI stack (blowup 128, 27
// without-replacement queries, 16-bit grinding) so its cost is directly
// comparable to sha_air and secp_air and the 2^18 STK2 placeholder measurement.
//
// ==============================  THE AIR  ===================================
//
// The commitment is the standard Poseidon SPONGE: rate 8 / capacity 4, 30 rounds
// (4 full, 22 partial, 4 full), x^7 S-box, round constants added to all 12 lanes
// every round. The secret packs INJECTIVELY as 8 big-endian 32-bit limbs
//   limb[i] = S[4i]<<24 | S[4i+1]<<16 | S[4i+2]<<8 | S[4i+3]   (each < 2^32 < p)
// absorbed into rate lanes 0..7, with length-domain-separation state[11] += 8.
// The input state is
//   [ limb[0..7], 0, 0, 0, 8 ]   (lanes 8..10 zero; lane 11 = length 8).
// The output is the first 4 lanes after the 30-round permutation, serialized
// 8-byte LE -> Cx (32 bytes). (len == 8 == rate: one absorb + one permute.)
//
// Trace: N = 32 rows. Row r is Poseidon state ENTERING round r (row 0 = input;
// row 30 = state after the 30 rounds = the output; row 31 = inert tail = 0).
// Committed columns:
//   STATE[12]  the 12 Poseidon lanes at this row
//   SBOX[12]   sbox[i] = (state[i] + RC_r[i])^7 — the post-round-constant x^7
//              helper (degree-7), kept for ALL lanes every row so the local
//              constraint is uniform degree 7 and the transition stays low degree.
// Public control columns (verifier-reconstructed):
//   selRound   1 on rows 0..29, 0 on rows 30,31 (disables the wrap)
//   selFull    1 on full-round rows {0,1,2,3,26,27,28,29}, 0 on partial + tail
//   RC[12]     the round constants for this row's round (rows 0..29), 0 on tail
//
// Constraints (FED = the value fed into the MDS mix):
//   local (every row):   SBOX[i] - (STATE[i] + RC_r[i])^7 = 0            (deg 7)
//   trans (selRound):    next.STATE[i] - sum_j MDS[i][j]*FED[j] = 0      (deg 3)
//        FED[0]   = SBOX[0]                          (lane 0: S-box always)
//        FED[j>=1]= selFull*SBOX[j] + (1-selFull)*(STATE[j]+RC_r[j])
//                   (full: S-box output; partial: linear pass-through)
//   boundary (public):   row0 STATE[8..10]=0, row0 STATE[11]=8 (length-sep),
//                        row30 STATE[0..3]=fp4(Cx)  (output == public Cx)
//   row0 STATE[0..7] = the 8 rate limbs are FREE committed columns — the PRIVATE
//   secret; nothing pins them. max constraint degree 7 (< MAX_CONSTRAINT_DEGREE 8).
//
// SCOPE — WHAT THIS STANDALONE GADGET PROVES (do NOT overstate). The 8 input
// limbs are free Fp cells: this proves knowledge of an **Fp^8 preimage** of Cx
// (some eight field elements Poseidon-hash to Cx), NOT knowledge of a canonical
// 32-BYTE secret. The injective 8x32-bit packing requires
// each limb to be a canonical 32-bit value — that constraint is NOT present here
// (there is no in-circuit byte source and no range gadget). The full 32-byte /
// canonical-limb binding is established in the INTEGRATED clause-1 path
// (hkdf_air), where each rate limb is sourced as a 32-bit recomposition of the
// boolean, Hout-bound bank-6 bit decomposition (RecompHalf), hence < 2^32 by
// construction. This file is a MEASUREMENT + commitment-opening gadget; rely on
// hkdf_air, not this, for the byte binding.
//
// Soundness of the reduction: given public Cx, the 30 round transitions force
// row30 = Poseidon(row0), and the boundary forces row30[0..3] = fp4(Cx), the
// input padding lanes to zero and lane 11 to the length; so a valid proof exists
// iff the prover knows an Fp^8 tuple with COMMIT(tuple) = Cx. stark::PoseidonHash
// (native) is the independent ground truth the witness generator and tests match.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_COMMIT_AIR_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_COMMIT_AIR_H

#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/stark_common.h>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace QSAVE::seedproof::commitair {

//! Magic bytes identifying a commitment-AIR proof: "STKC" (STK-Commitment).
static constexpr uint8_t COMMIT_PROOF_MAGIC[4] = {'S', 'T', 'K', 'C'};
static constexpr uint8_t COMMIT_PROOF_VERSION = 0x01;

//! Shared STK2 soundness profile (apples-to-apples with sha_air and secp_air and the 2^18 shape).
static constexpr uint32_t COMMIT_BLOWUP_FACTOR = stark::REQUIRED_BLOWUP_FACTOR;
static constexpr uint32_t COMMIT_NUM_QUERIES = stark::REQUIRED_NUM_QUERIES;
static constexpr uint32_t COMMIT_GRINDING_BITS = stark::GRINDING_BITS;

//! The 30-round Poseidon sponge occupies 31 active rows (input + 30 round
//! outputs); padded to the next power of two, 32.
static constexpr uint32_t COMMIT_TRACE_LENGTH = 32;
//! Committed columns: 12 state lanes + 12 (state+RC)^7 helper lanes.
static constexpr uint32_t COMMIT_NUM_COLUMNS = 2 * stark::POSEIDON_WIDTH; // 24
//! Public control columns: selRound, selFull, and the 12 round-constant lanes.
static constexpr uint32_t COMMIT_NUM_CTRL = 2 + stark::POSEIDON_WIDTH; // 14

//! Deserialized commitment-AIR proof. Field order == serialized order.
struct CommitStarkProof {
    uint32_t trace_length{0};
    uint32_t num_columns{0};
    uint32_t blowup_factor{0};
    uint32_t num_queries{0};
    uint32_t fri_layers{0};
    uint64_t grinding_nonce{0};

    //! Public journal: the claimed commitment Cx (32 bytes).
    std::vector<unsigned char> cx;

    std::array<stark::Fp, stark::POSEIDON_CAPACITY> trace_commitment{};
    std::array<stark::Fp, stark::POSEIDON_CAPACITY> constraint_commitment{};
    std::vector<std::vector<stark::Fp>> ood_trace_evals; //!< [2][num_columns]
    std::vector<stark::Fp> ood_constraint_evals;         //!< [1]
    std::vector<std::array<stark::Fp, stark::POSEIDON_CAPACITY>> fri_commitments;
    std::vector<stark::Fp> fri_final_coeffs;
    std::vector<stark::QueryProof> queries;
};

//! Exact serialized proof byte length (pure function of the fixed shape). 0 on
//! invalid inputs.
uint64_t CommitProofExactLength();

//! Deserialize; validates all pinned parameters and rejects trailing bytes.
bool DeserializeCommitProof(std::span<const unsigned char> data, CommitStarkProof& proof);

//! PROVE (not on the consensus path) that Cx = COMMIT(secret32) with
//! `secret32` a PRIVATE witness, bound to `binding32` (the 32-byte PPIH-slot
//! transcript binding, kept for shape parity with sha_air, secp_air and STK2). On success returns
//! the serialized proof and writes the 32-byte commitment to `cx_out`. The secret
//! never enters the journal or any public column; internal secret-bearing scratch
//! is cleansed on every return path. Fails closed (empty) on any inconsistency,
//! including a failed native evaluation of every AIR constraint over the trace.
std::vector<unsigned char> ProveCommitment(std::span<const unsigned char> secret32,
                                           std::span<const unsigned char> binding32,
                                           std::vector<unsigned char>& cx_out);

//! VERIFY a deserialized commitment proof: it recomputes the public control
//! column and the fp4(Cx) output boundary from the proof's journal Cx and the
//! binding, runs the full Fiat-Shamir replay, the OOD composition identity,
//! Merkle paths, FRI + the final degree bound and grinding. The verifier learns
//! only Cx. Deterministic; fail-closed.
bool VerifyCommitmentProofCore(const CommitStarkProof& proof,
                               std::span<const unsigned char> binding32);

//! Constraint-count statistics for the measurement report (pure function).
struct CommitAirStats {
    uint32_t num_columns;
    uint32_t transition_constraints; //!< all non-boundary constraint instances
    uint32_t boundary_constraints;   //!< fixed count
    uint32_t max_constraint_degree;
    uint32_t rows;
};
CommitAirStats GetCommitAirStats();

} // namespace QSAVE::seedproof::commitair

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_COMMIT_AIR_H
