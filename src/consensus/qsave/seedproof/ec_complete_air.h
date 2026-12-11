// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE seed-derivation clause-2: COMPLETE-FORMULA secp256k1 scalar
// multiplication k*G (the elliptic-curve stage), and its measurement.
//
// secp_air measured an AFFINE always-add ladder with a KNOWN ±G
// completeness gap: role-3 computes (Gx - X3)^{-1}, which is undefined whenever
// the accumulator's x equals Gx (i.e. the accumulator hits ±G), so a scalar
// whose intermediate accumulator hits ±G is UNPROVABLE — a legitimate holder
// unable to spend. Unacceptable for consensus.
//
// This module closes that gap with the Renes-Costello-Batina (2016) COMPLETE addition
// formulas for prime-order short-Weierstrass curves with a=0 (secp256k1 has
// a=0, b=7, b3=21), in Jacobian-free HOMOGENEOUS PROJECTIVE coordinates. The
// complete add (their Algorithm 7) and complete double (Algorithm 9) have NO
// exceptional inputs: they compute the correct result for P=Q, P=-Q, P=O, Q=O
// and all ±G cases with a single straight-line formula and no branches — hence
// byte-deterministic (no per-proof randomization). The point at infinity is the
// representable projective point O = (0:1:0).
//
// This header exposes:
//   (a) the reference COMPLETE formulas over the secp_air U256/mod-p256 helpers
//       (the out-of-circuit witness arithmetic the future AIR will arithmetize),
//       used to DEMONSTRATE that the ±G gap is closed — every edge case the
//       affine ladder cannot represent is computed correctly here; and
//   (b) EcCompleteProjection: the complete-formula k*G AIR COST, projected from
//       secp_air's measured baseline (4096 rows x 820 cols, 352,241 B, ~114 s) via the
//       exact RCB chain accounting, plus the COMPOSED-trace projection
//       (one k*G folded into the hardened-CKD AIR's 1441-col x 1024-row trace), the
//       input to the choice between one composed proof and segment-bound proofs.
//
// The complete-formula AIR that arithmetizes these chains in the non-native
// 16-bit-limb carry-chain framework is declared further down in this header.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_EC_COMPLETE_AIR_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_EC_COMPLETE_AIR_H

#include <consensus/qsave/seedproof/secp_air.h>

#include <array>
#include <cstdint>
#include <span>

namespace QSAVE::seedproof::eccomplete {

using secpspike::AffinePoint;
using secpspike::U256;

//! Homogeneous projective point (X:Y:Z); the point at infinity is (0:1:0).
struct ProjPoint {
    U256 X, Y, Z;
};

//! The projective point at infinity O = (0:1:0).
ProjPoint ProjInfinity();

//! Lift an affine point to projective (X:Y:1).
ProjPoint ToProjective(const AffinePoint& a);

//! Is this the point at infinity? (Z == 0.)
bool IsInfinity(const ProjPoint& p);

//! Convert projective back to affine; returns false for O (no affine rep).
bool ToAffine(const ProjPoint& p, AffinePoint& out);

//! RCB COMPLETE addition (Algorithm 7, a=0): correct for ALL inputs including
//! P==Q (doubling), P==-Q (-> O), P==O, Q==O, and every ±G case. No branches.
ProjPoint CompleteAdd(const ProjPoint& p, const ProjPoint& q);

//! RCB COMPLETE doubling (Algorithm 9, a=0): correct for ALL inputs incl. O.
ProjPoint CompleteDouble(const ProjPoint& p);

//! Complete double-and-add k*G, MSB-first, accumulator starting at O (which the
//! complete formulas represent). `k32` is 32-byte big-endian. Never exceptional.
//! Writes the affine result to `out` (false only if k ≡ 0, i.e. k*G = O).
bool ScalarMulG(std::span<const unsigned char> k32, AffinePoint& out);

//! Two projective points equal as PROJECTIVE-EQUIVALENCE classes
//! (X1*Z2 == X2*Z1 and Y1*Z2 == Y2*Z1), so (X:Y:Z) ~ (λX:λY:λZ) compare equal.
bool ProjEqual(const ProjPoint& a, const ProjPoint& b);

// ============================================================================
// MEASUREMENT / PROJECTION.
// ============================================================================

//! The exact RCB chain accounting per double-and-add bit-step, and the
//! resulting complete-formula k*G AIR shape + composed-trace shape, projected
//! from secp_air's measured baseline. All fields are derived, not guessed; see the
//! .cpp for the methodology and the secp_air anchor points.
struct EcCompleteProjection {
    // --- per bit-step chain accounting (non-native mults = carry chains) ---
    uint32_t add_chains;      //!< RCB complete-add full mults (Alg 7)
    uint32_t double_chains;   //!< RCB complete-double full mults (Alg 9)
    uint32_t select_ops;      //!< bit-conditional coordinate selects
    uint32_t chains_per_step; //!< add + double
    uint32_t rows_per_step;   //!< chains + selects + pad, next power of two

    // --- projected complete-formula k*G AIR (256-bit) ---
    uint32_t columns;         //!< register banks + shared crumb/q'/carry columns
    uint32_t rows;            //!< steps * rows_per_step (power of two)
    uint64_t cells;
    uint32_t proof_bytes;     //!< projected (scaled from secp_air's per-column opening)
    uint32_t prove_seconds;   //!< projected (scaled from secp_air's per-cell rate)

    // --- secp_air baseline (measured) for the delta ---
    uint32_t a5_columns;
    uint32_t a5_rows;
    uint32_t a5_proof_bytes;
    uint32_t a5_prove_seconds;

    // --- composed trace: one k*G folded into the hardened-CKD trace (1441 x 1024) ---
    uint32_t composed_columns; //!< kG columns + CKD columns (coexisting)
    uint32_t composed_rows;    //!< max(kG rows, CKD rows), power of two
    uint64_t composed_cells;
    uint32_t composed_proof_bytes;

    // --- segment alternative: separate CKD + kG proofs linked by a boundary ---
    uint32_t segment_ckd_proof_bytes; //!< measured (hardened-CKD proof)
    uint32_t segment_kg_proof_bytes;  //!< == proof_bytes
    uint32_t segment_total_bytes;
};

//! Compute the projection (pure function).
EcCompleteProjection GetEcCompleteProjection();

// ============================================================================
// RCB AIR arithmetization audit. The full STK2-verified complete-formula
// k*G AIR is a large build (256 double-and-add steps, ~20 non-native chains each
// in secp_air's 16-bit-limb carry-chain framework). Before that trace/boundary/STARK
// plumbing is written, this audit validates the LOAD-BEARING core natively: that
// one complete double-and-add step (double Alg 9 + add Alg 7) decomposes into
// exactly the expected non-native chains AND that every chain CLOSES with an
// in-range quotient q' (< 2^260, 17 limbs) and carries (|c| < 2^23) — i.e. is
// realizable in secp_air's STARK-verified chain gadget with the same soundness. It
// runs the audit on a GENERIC step and on the ±G-hitting step (accumulator == G),
// evidencing the "±G provable in the AIR" inheritance.
// ============================================================================
struct RcbChainAudit {
    uint32_t num_chains;      //!< non-native mult chains in one double-and-add step
    uint32_t double_chains;   //!< of those, from the doubling (Alg 9)
    uint32_t add_chains;      //!< of those, from the addition (Alg 7)
    bool all_close;           //!< every chain divides p256 exactly, q'/carries in range
    uint32_t max_q_top_limb;  //!< max value of q' limb 16 seen (must be < 16)
    int64_t max_abs_carry;    //!< max |carry| seen (must be < 2^23)
};

//! Audit the chains of the complete double-and-add step 2*acc + (bit ? G : O).
RcbChainAudit AuditRcbStep(const AffinePoint& acc, bool bit);

// ============================================================================
// The COMPLETE-FORMULA k*G AIR itself: a real trace + native
// CheckTrace (the fast-loop iteration surface). The RCB double-and-add ladder
// arithmetized as secp_air's 16-bit-limb carry-chain framework: 30 non-native chains
// per step (12 double + 15 add + 3 accumulator-reduction, incl. the 3 b3-const
// folds and 4 range-forced materializations) laid out one-chain-per-row over a
// 32-row step, projective accumulator carried across the step boundary, addend
// Q=bit?G:O bit-forced, scalar recomposed. The four composition-layer soundness
// constraints (copy-schedule no-re-seed / bit-forced select / scalar
// recomposition / step-±G-through-boundary) are ALL enforced by CheckTrace.
//
// This is the standalone measurement build; k is bound to the PUBLIC test scalar
// (derivation-binding to the hardened-CKD k_i is a composition step, not wired here).
// ============================================================================

//! Shape of the complete-formula k*G AIR (design-derived, pure function).
struct KgAirShape {
    uint32_t banks;           //!< 16-limb register banks (projective acc + Q + products + reductions)
    uint32_t rows_per_step;   //!< 32 (30 chains + bit/select/carry row + pad)
    uint32_t chains_per_step; //!< non-native carry chains per double-and-add step
    uint32_t double_chains;   //!< of those, from the RCB double (Alg 9) + its materializations
    uint32_t add_chains;      //!< of those, from the RCB add (Alg 7) + its materializations
    uint32_t reduce_chains;   //!< accumulator (RX,RY,RZ) -> reduced next-acc banks
    uint32_t columns;         //!< banks*16 + bit + scalar-acc(16 limbs+16 carries+128 crumbs) + q' + carries + chain crumbs
    uint32_t crumb_columns;   //!< shared per-row chain range-check columns (FCR+QCR+CCR)
};
KgAirShape GetKgAirShape();

//! Result of a native CheckTrace over a full nbits-step k*G trace.
struct KgAirCheck {
    bool built;            //!< trace construction + every FillChainWitness closed
    bool check_passed;     //!< native CheckTrace: EVERY constraint (all 4 comp. layers) == 0
    bool point_locked;     //!< normalized final acc == libsecp/reference k*G
    uint32_t nsteps;       //!< scalar bit-steps in this trace
    uint32_t rows;         //!< nsteps * 32
    uint32_t columns;      //!< == GetKgAirShape().columns
    uint32_t max_q_top_limb; //!< max q' limb-16 across all chains (must be < 16)
    int64_t max_abs_carry;   //!< max |carry| across all chains (must be < 2^23)
    AffinePoint point;     //!< the computed k*G (affine), when point_locked
};

//! Build the k*G AIR trace for the `nbits`-bit MSB-first scalar `k32` (big-endian,
//! must have < nbits significant bits; nbits up to 256 — the scalar accumulator is
//! LIMB-DECOMPOSED so the bits->scalar recomposition is exact for a full 256-bit k)
//! and run the native CheckTrace. This is the deliverable surface:
//! `check_passed && point_locked` means the full construction — all four
//! composition constraints + the 30-chain RCB field layer — is native-green and
//! the output equals k*G. Fail-closed.
KgAirCheck KgAirNativeCheck(std::span<const unsigned char> k32, uint32_t nbits);

// ============================================================================
// STARK pass — the full STK2 STARK prover/verifier over the 1482-col k*G AIR.
// Same soundness profile as secp_air (blowup 128, 27 without-replacement
// queries, 16-bit grinding); file-local STK2 helpers.
// The public journal is the claimed output point P (affine x||y); the boundary
// PINS the readout to P (obligation 1) so a forged P is verifier-rejected.
// STANDALONE-MEASUREMENT POSTURE (superseded in
// composition): journaling P is legitimate HERE — this standalone prover exists to
// measure and lock the k*G primitive and P is its public output. In the COMPOSED QD4
// recovery prover P is SECRET (a revealed pubkey is Shor-breakable, the attack QD4
// prevents), so that prover does NOT journal P and masks the (px,py) readout lanes
// under the blind-all. This KgStarkProof struct is a MEASUREMENT journal and MUST
// NOT be serialized into a composed recovery proof's public journal.
// ============================================================================

//! Magic + version for a k*G STARK proof: "STKG" (STK-kG).
static constexpr uint8_t KG_PROOF_MAGIC[4] = {'S', 'T', 'K', 'G'};
static constexpr uint8_t KG_PROOF_VERSION = 0x01;

//! Deserialized k*G STARK proof (field order == serialized order).
struct KgStarkProof {
    uint32_t trace_length{0};
    uint32_t num_columns{0};
    uint32_t blowup_factor{0};
    uint32_t num_queries{0};
    uint32_t fri_layers{0};
    uint32_t nsteps{0}; //!< ladder blocks (trace_length/32 - 1); pins the readout row
    uint64_t grinding_nonce{0};
    std::array<unsigned char, 64> point{}; //!< claimed P = k*G, x||y big-endian
    std::array<stark::Fp, stark::POSEIDON_CAPACITY> trace_commitment{};
    std::array<stark::Fp, stark::POSEIDON_CAPACITY> constraint_commitment{};
    std::vector<std::vector<stark::Fp>> ood_trace_evals; //!< [2][num_columns]
    std::vector<stark::Fp> ood_constraint_evals;         //!< [1]
    std::vector<std::array<stark::Fp, stark::POSEIDON_CAPACITY>> fri_commitments;
    std::vector<stark::Fp> fri_final_coeffs;
    std::vector<stark::QueryProof> queries;
};

//! PROVE a full 256-bit-capable k*G STARK for the `nbits`-bit scalar `k32`
//! (nbits+1 must be a power of two so the trace length is a power of two).
//! `binding32` is the transcript binding. On success returns the serialized
//! proof and writes the claimed P = k*G (x||y) to `point_out`. Fail-closed.
std::vector<unsigned char> ProveKgStark(std::span<const unsigned char> k32, uint32_t nbits,
                                        std::span<const unsigned char> binding32,
                                        std::array<unsigned char, 64>& point_out);

//! Deserialize a k*G STARK proof; validates pinned params, rejects trailing bytes.
bool DeserializeKgProof(std::span<const unsigned char> data, KgStarkProof& proof);

//! TEST-ONLY: the same prover WITHOUT the zero-knowledge blinding, used to
//! demonstrate that the un-blinded openings leak the scalar k (never a prod path).
std::vector<unsigned char> ProveKgStarkUnblinded_TESTONLY(std::span<const unsigned char> k32, uint32_t nbits,
                                                          std::span<const unsigned char> binding32,
                                                          std::array<unsigned char, 64>& point_out);

//! TEST-ONLY: the off-domain opening points a proof exposes — the OOD frame
//! points z, z_g and the 27 query LDE x-coordinates — recomputed by replaying the
//! Fiat-Shamir transcript (for the hiding rank check + the k-recovery attack).
struct KgOodQueryPoints {
    stark::Fp z, z_g;
    std::vector<stark::Fp> query_x;
};
bool KgOodQueryPoints_TESTONLY(const KgStarkProof& proof, std::span<const unsigned char> binding32,
                               KgOodQueryPoints& out);

//! Internal: validate that the Fp constraint-group evaluator vanishes on exactly
//! the active rows (matches the native CheckTrace). Fail-closed.
bool KgStarkGroupsValidate(std::span<const unsigned char> k32, uint32_t nbits);

//! VERIFY a deserialized k*G proof against its public point P and the binding.
//! Full Fiat-Shamir replay, OOD composition identity (all ~67 constraint groups
//! with closed-form vanishing polynomials + the readout last-block masking),
//! Merkle paths, FRI + final degree bound, grinding. Deterministic, fail-closed.
//! A proof whose journal claims P' != k*G fails the readout boundary here.
bool VerifyKgProofCore(const KgStarkProof& proof, std::span<const unsigned char> binding32);

//! EXACT serialized STK2 proof size (bytes) for the complete-formula k*G AIR at
//! `trace_length` rows (a power of two), computed from the fixed STK2
//! serialization for the AS-BUILT 1482-column shape — the SAME closed form the
//! prover's byte-exact assertion uses (cf. secp_air's SecpProofExactLength), so
//! it is the real proof size the STK2 prover would emit, not a projection. 0 for
//! an invalid trace length. (prove/verify wall-clock still require the prover
//! build; this replaces the projected proof-BYTES with the exact figure.)
uint64_t KgStarkProofBytes(uint32_t trace_length);

//! Non-vacuity gate for the native CheckTrace ("never a false green"): build a
//! VALID nbits-step trace, then increment the single cell (`tamper_col`,
//! `tamper_row`) and re-run CheckTrace. Returns true iff CheckTrace REJECTS the
//! tampered trace (the expected result). Fail-closed / returns false on bad args.
bool KgAirTamperRejected(std::span<const unsigned char> k32, uint32_t nbits,
                         uint32_t tamper_col, uint32_t tamper_row);

//! Run just the 30-chain field layer of ONE double-and-add
//! step over projective accumulator `acc` and scalar `bit`, reporting whether
//! every chain closes in secp_air's gadget (q' 17 limbs top<16, carries |c|<2^23). Used
//! to reproduce the audit's closure inside the AIR trace's FillChainWitness path.
bool KgAirStepChainsClose(const ProjPoint& acc, bool bit,
                          uint32_t& max_q_top_limb, int64_t& max_abs_carry,
                          uint32_t& chains_closed);

// ============================================================================
// SEGMENT form — the NON-HARDENED CKD step m/index (index < 2^31), proven by
// COMPOSING the k*G segment proof with a non-hardened CKD/HMAC segment
// via a PUBLIC-INPUT binding. It is built as SEGMENTS (not one monolithic
// trace). This header lands (a) the seg-2 reference arithmetic (serP + the
// non-hardened HMAC + add-with-reduce), native-locked to the fixture, and (b) the
// SEGMENT-LINK design (documented below) — the composition-soundness surface.
//
// ===================  THE SEGMENT LINK (soundness crux)  ====================
//
// Three segments share ONE secret scalar; the link forces them EQUAL with no way
// for a prover to feed a different scalar to the EC proof than the derivation
// produced (else: pair a victim's P with a self-chosen k_par -> forge the wrong
// pubkey into the message).
//
//   seg-0  hardened CKD step  -> outputs k_i = the m/index-parent key
//          (ckd_air COL_C2_KI = the mod-n add-with-reduce output, e.g. the m/0'
//          child edb2e14f...). This is the PARENT of the non-hardened step.
//   seg-1  k*G proof (this file): secret scalar k, PUBLIC P = k*G.
//   seg-2  non-hardened CKD: secret k_par, PUBLIC serP(P) fed into
//          I = HMAC-SHA512(c_par, serP(P) || ser32(index)); child = (I_L + k_par) mod n.
//
// SHARED PUBLIC BINDING VALUE: a hiding+binding commitment C_k to the scalar,
// computed IDENTICALLY in all three segments from the scalar's CANONICAL 16-bit
// limbs (crumb-range-checked, < n): C_k = Poseidon(k_limbs || blind), blind a
// per-derivation seed-derived shared secret (deterministic, so all segments get
// the SAME blind; makes C_k perfectly hiding). C_k is a PUBLIC journal field of
// EACH segment.
//
// BOUNDARY CONSTRAINT IN EACH SEGMENT (equality at BOTH proof boundaries):
//   seg-0 : COL_C2_KI recomposes to k_limbs; C_k = Poseidon(k_limbs||blind) pinned.
//   seg-1 : the ladder's committed scalar recomposes to k_limbs; C_k pinned; AND
//           the readout boundary pins P = k*G. So C_k <-> k <-> P are all bound.
//   seg-2 : the add-with-reduce k_par register recomposes to k_limbs; C_k pinned;
//           AND serP(P) is taken as a PUBLIC input to the HMAC message.
//
// THE LINK CHECK (segment verifier): verify each proof, then require
//   seg0.C_k == seg1.C_k == seg2.C_k   (byte-equal public commitments)   AND
//   seg1.P feeds seg2's serP(P) input.
// By C_k's binding, k_i == k == k_par; by seg-1, P is that scalar's pubkey; so the
// message serP(P) uses the CORRECT parent pubkey and the add uses the CORRECT k_par.
//
// WHY THE LINK ATTACK IS BLOCKED: an attacker wanting a victim's P with a
// self-chosen k_par' needs seg1.C_k (= C(victim k)) == seg2.C_k (= C(k_par')),
// which by binding forces victim k == k_par' — impossible without the victim's
// secret. Bounded: each scalar < n, canonical limbs, so C_k commits a unique value.
//
// NOTE: adding the C_k commitment gadget to seg-1 (the k*G AIR) and seg-2
// (the non-hardened CKD AIR) + the segment verifier is the remaining STARK build;
// this header lands the design + the seg-2 reference arithmetic (fixture-locked).

//! SEC compressed encoding serP(P) = (0x02|(Py&1)) || Px(32 BE), 33 bytes. P must
//! be a valid affine point (on-curve, canonical) — the PUBLIC point from seg-1.
std::array<unsigned char, 33> SerpCompressed(const AffinePoint& p);

//! seg-2 reference arithmetic: the NON-HARDENED child of a parent (k_par, c_par)
//! at `index` (< 2^31). Computes P = k_par*G, I = HMAC-SHA512(c_par,
//! serP(P) || ser32(index)), child priv = (parse256(I_L) + k_par) mod n, child
//! chain = I_R. Returns false on the invalid-child rule (I_L >= n or child == 0).
//! This is the witness arithmetic seg-2's AIR arithmetizes (reusing the hardened-CKD HMAC +
//! add-with-reduce with the DIFFERENT non-hardened message serP(P)||index).
bool NonHardenedChild(std::span<const unsigned char> k_par32,
                      std::span<const unsigned char> c_par32,
                      uint32_t index,
                      std::array<unsigned char, 32>& child_priv,
                      std::array<unsigned char, 32>& child_chain);

// ============================================================================
// Witness layer — the C_k commitment the in-circuit gadget must produce.
//
// C_k = Poseidon(k) — the AuthorityCommitment construction verbatim,
// with no blind. The 32-byte
// scalar packs INJECTIVELY as 8 big-endian 32-bit limbs into the Poseidon rate
// lanes 0..7 (each < 2^32 < p), capacity lanes 8..10 = 0, length-domain-sep
// lane 11 = 8; then the standard round-constant 30-round Poseidon SPONGE
// (stark::PoseidonHash, 4 full / 22 partial / 4 full). ComputeCk() CALLS
// statement.cpp's AuthorityCommitment, so it is byte-identical to it — this is
// exactly the commitment the post-swap commit_air Poseidon AIR arithmetizes, so
// the in-circuit C_k gadget reuses that AIR (faithful reuse, no novel
// arithmetization). The gadget hashes SBL_final DIRECTLY (the verified no-slack
// operative register, k*G AIR line 993), so C_k inherits airtightness condition #1
// (recomposition-no-slack) by construction.
//
// WHY NO BLIND (condition #2 DROPPED) — STANDALONE-MEASUREMENT SCOPE ONLY. In THIS
// standalone measurement prover binding is collision-resistance (blind-independent)
// and hiding is redundant because P = k*G is journaled as this prover's PUBLIC
// output, so Poseidon(k) leaks nothing about k beyond what the journaled P already
// does; C_k is structurally IDENTICAL to AuthorityCommitment here. This rationale is
// LEGITIMATE for the standalone prover, whose purpose is to measure and lock the k*G
// primitive (not to hide a recovery).
//
// It does NOT carry into the COMPOSED QD4 recovery prover. There P is SECRET (a revealed pubkey is
// Shor-breakable, the exact attack QD4 exists to prevent) and is NOT journaled. So
// "hiding is redundant because P is public" has no public P to be redundant against,
// and the transferable inference "C_k needs no blind because P is public" FAILS in
// composition: there the C_k Poseidon STATE+SBOX preimage lanes are a secret
// committed lane, masked by the blind-all like any other committed column. This
// note does NOT decide whether C_k is a public journal field or an internal blinded
// wire (that question is left open here); it retracts ONLY the
// P-is-public reason for dropping the blind, which is void once P is secret.
// ============================================================================

//! The 32-byte public commitment C_k = Poseidon(k) == AuthorityCommitment(k32).
std::array<unsigned char, 32> ComputeCk(std::span<const unsigned char> k32);

//! Airtightness condition #4 (canonical-limb uniqueness): the recomposed scalar
//! is < n (secp256k1 order). The SBL limbs are already crumb-ranged in-circuit;
//! this is the added mod-n bound so the C_k preimage is a UNIQUE canonical scalar.
//! Returns true iff parse256(k32) < n.
bool ScalarLtN(std::span<const unsigned char> k32);

// ============================================================================
// REUSE — run the Poseidon C_k gadget over an ARBITRARY
// 32-byte scalar (e.g. seg-2's k_par register value), decoupled from the k*G
// ladder. This is the SAME 24-col x 32-row sub-trace + round/input/output
// constraints as KgSegmentCkNativeCheck — KgCkBuildSubTrace / KgCkRoundsHold /
// KgCkEvaluate verbatim, cross-locked to stark::PoseidonHash and
// ComputeCk/AuthorityCommitment. No second Poseidon. The seg-2 CKD AIR binds its
// own private k_par register to `input_lanes` (pack8_BE of the committed scalar).
// ============================================================================
struct ScalarCkGadget {
    bool built{false};        //!< sub-trace constructed + cross-locked to PoseidonHash
    bool rounds_ok{false};    //!< in-circuit Poseidon rounds ((state+RC)^7 + FED MDS) all hold
    bool input_bound{false};  //!< row0 rate lanes 0..7 == pack8_BE(k_bind32), cap 8..10==0, len==8
    bool output_bound{false}; //!< row30 STATE[0..3] == fp4(C_k) (Poseidon OUTPUT) + inert tail zero
    std::array<unsigned char, 32> ck{};     //!< journal C_k == ComputeCk(k_commit32)
    std::array<stark::Fp, 8> input_lanes{}; //!< pack8_BE(k_commit32): the row-0 rate lanes
};
//! Honest path: pass `k_commit32 == k_bind32`. The recomposition-slack negative
//! (wrong k_par) passes `k_commit32 != k_bind32` — `input_bound` is then false.
ScalarCkGadget CkGadgetOverScalar(std::span<const unsigned char> k_commit32,
                                  std::span<const unsigned char> k_bind32);

// ============================================================================
// In-circuit gadget — the Poseidon C_k COMMITMENT arithmetized ON the
// k*G AIR (seg-1). ADDITIVE: the existing k*G trace / constraints /
// boundary are UNTOUCHED (KG_NUM_COLS, the 97 boundary points, the 67 constraint
// groups unchanged). The gadget adds a 24-column x 32-row Poseidon sub-trace (the
// SAME shape as commit_air: 12 STATE + 12 (state+RC)^7 SBOX lanes over the 30-round
// sponge, rows 0..29 the round states, row 30 the output, row 31 the inert tail)
// plus the C_k journal field and its input/output bindings.
//
// FAITHFUL REUSE: the permutation IS the post-swap commit_air Poseidon AIR — the
// SAME round constants (stark::LoadRoundConstants), MDS (stark::LoadMDSMatrix),
// x^7 S-box, full/partial schedule, length-domain-sep and FED transition — mirrored
// cell-for-cell and cross-checked at runtime against BOTH stark::PoseidonHash and
// ComputeCk() (== AuthorityCommitment). No second, subtly-different Poseidon.
//
// The load-bearing tie: the 8 Poseidon rate lanes at row 0 are constraint-bound to
// pack8_BE(KG_COL_SBL[readout]) — the k*G AIR's no-slack "scalar-so-far" register,
// forced == k with ZERO slack (ec_complete_air.cpp line 966 doubling recurrence +
// line 993 readout). The gadget hashes SBL_final DIRECTLY (no separate scalar
// register), so C_k cannot commit a scalar other than the one k*G actually used.
//
// The airtightness conditions map to concrete columns/constraints:
//  #1 no-slack input : row0 STATE[0..7] == pack8_BE(KG_COL_SBL[readout]); (input_bound)
//  #2 blind          : DROPPED for THIS standalone measurement pass (C_k =
//     Poseidon(k), no blind lanes). Standalone-measurement posture, superseded
//     in composition: see #5/#6 and the WHY NO BLIND note
//     above — the composed recovery prover masks the C_k preimage lanes under the
//     blind-all; the "P is public" blind-drop reason does NOT carry there.
//  #3 C_k in-circuit : row30 STATE[0..3] == fp4(journal C_k) == Poseidon OUTPUT; (ck_output_bound)
//  #4 canonical uniq : SBL_final < n (== ScalarLtN, ckd_air mod-n borrow); (sbl_lt_n)
//  #5/#6 hiding/no-mask-skip : the COMPOSED-RECOVERY posture, superseding
//     the standalone #2 blind-drop above. When the segment-STARK prove path is built,
//     the added Poseidon STATE+SBOX lanes carry the SECRET k-derived preimage and MUST
//     be masked by KgDeriveBlindKey/KgBlindColumn exactly like SBL/BIT/banks; journal
//     C_k stays public as a journal field, NOT by skipping a column mask. That
//     masking + the k-recovery-on-openings negative belong to the STARK pass, which
//     is deferred; this native pass reaches #1/#3/#4 green + the
//     recomposition-slack negative (the #1 attack).
// ============================================================================

//! Result of the native (ms-level) C_k gadget check: the existing k*G AIR
//! stays green AND the additive in-circuit Poseidon C_k gadget holds. All bool
//! fields true + `ck == ComputeCk(k32)` is the native-green condition.
struct KgCkGadgetCheck {
    bool built;            //!< k*G trace + C_k sub-trace both constructed
    bool kg_check_passed;  //!< the EXISTING KgCheckTrace over the k*G AIR (untouched) is green
    bool ck_rounds_ok;     //!< in-circuit Poseidon rounds (local (state+RC)^7 + FED transition) all == 0
    bool input_bound;      //!< #1: row0 STATE[0..7] == pack8_BE(SBL_final), capacity 8..10==0, 11==8
    bool ck_output_bound;  //!< #3: row30 STATE[0..3] == fp4(journal C_k) (Poseidon OUTPUT)
    bool sbl_lt_n;         //!< #4: SBL_final < n
    bool ck_matches_ref;   //!< journal C_k == ComputeCk(k32) == AuthorityCommitment(k) (ground truth)
    std::array<unsigned char, 32> ck; //!< the journaled PUBLIC commitment C_k
    uint32_t added_columns; //!< Poseidon columns added (STATE 12 + SBOX 12 = 24)
    uint32_t added_rows;    //!< 32 (one 30-round sponge block, padded)
    uint32_t nsteps;        //!< scalar bit-steps of the underlying k*G trace
};

//! SEGMENT-readout native check: build the FULL k*G trace (existing, unchanged)
//! and the ADDITIVE in-circuit Poseidon C_k gadget over KG_COL_SBL_final,
//! journaling C_k with the scalar k SECRET (SBL_final is NOT pinned to a public
//! kpub here — the standalone public-kpub tests keep their own path). Fail-closed.
//! `kg_check_passed && ck_rounds_ok && input_bound && ck_output_bound && sbl_lt_n &&
//! ck_matches_ref` is native-green.
KgCkGadgetCheck KgSegmentCkNativeCheck(std::span<const unsigned char> k32, uint32_t nbits);

//! RECOMPOSITION-SLACK negative (the #1 attack): build the k*G trace for `k_air`
//! (so KG_COL_SBL accumulates scalar B == k_air) but pin the Poseidon input/C_k to
//! `k_commit` (scalar A). The in-circuit input-binding + Poseidon-output
//! constraints MUST reject the mismatch. Returns true iff the gadget REJECTS
//! (the required result); false if it (wrongly) accepts or on any build error.
bool KgCkRecompositionSlackRejected(std::span<const unsigned char> k_air,
                                    std::span<const unsigned char> k_commit,
                                    uint32_t nbits);

// ============================================================================
// Read-only composition surface for the Composite Leaf STARK.
// Exposes the k*G AIR's trace builder and constraint-group evaluator
// WITHOUT the 32 public (px, py) readout boundary pins (so P remains SECRET
// and is bound in-circuit to serP -> SHA-256 -> RIPEMD-160 -> HASH160).
// ZERO constraints in ec_complete_air are modified.
// ============================================================================
uint32_t KgNumGroupCoeffs();
uint32_t KgNumInitBoundary(); //!< 65 (row-0 init boundaries only; px/py are private)
uint32_t KgColFcr();          //!< KG_COL_FCR (base-4 crumbs of fresh output bank)
uint32_t KgColSbl();          //!< KG_COL_SBL (16 limbs of scalar k)
bool KgBuildLeafTraceFp(std::span<const unsigned char> k32, uint32_t nbits,
                        std::vector<std::vector<stark::Fp>>& trace_fp,
                        AffinePoint& aff_out);
void KgAccumulateLeafCompositionLde(const std::vector<std::vector<stark::Fp>>& lde,
                                    uint32_t col_offset, uint32_t nbits, uint32_t blowup,
                                    stark::Fp coset_shift, const stark::Fp* gc, const stark::Fp* bc_init,
                                    std::vector<stark::Fp>& constraint_lde);
bool KgEvalLeafCompositionOod(const stark::Fp* ood0, const stark::Fp* ood1,
                              uint32_t nbits, stark::Fp z, const stark::Fp* gc,
                              const stark::Fp* bc_init, stark::Fp& out);

} // namespace QSAVE::seedproof::eccomplete

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_EC_COMPLETE_AIR_H
