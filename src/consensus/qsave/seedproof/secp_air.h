// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE seed-derivation clause-2 — MEASUREMENT SPIKE.
//
// In-circuit secp256k1 scalar multiplication k*G over the Goldilocks host
// field, expressed as an AIR (columns + transition/boundary constraints) and
// proved/verified by the STK2 prover/verifier machinery (same soundness
// profile: blowup 128, 27 without-replacement queries, 16-bit grinding,
// closed-form periodic vanishing polynomials), so its measured cost is
// directly comparable to the existing 2^18 placeholder-AIR measurement.
//
// THIS IS A SPIKE. It is NOT wired into the consensus verifier, has no
// IQSAVEVerifier adapter, no auth modes, no profile entry, and no activation
// path. Its purpose is to measure the real cost of the elliptic-curve term
// of the seed-derivation statement, for which Goldilocks is a poor host field,
// inside the actual STK2 stack.
//
// ==========================  THE STATEMENT  =================================
//
// "I know a scalar k such that P' = (2^BITS + k) * G", for public P' (affine,
// uncompressed coordinates) and BITS = N/8 - 1 (511 at the production shape
// N = 2^12). The 2^BITS offset is the standard affine-ladder blinding: the
// accumulator starts at G (never at infinity, which affine coordinates cannot
// represent), so after BITS double-and-add steps acc = (2^BITS + k) * G.
// Knowledge of k with P' = (2^BITS + k)*G is exactly knowledge of the discrete
// log of P' - 2^BITS*G; the measurement harness computes the expected P' for a
// given private key k out-of-circuit via libsecp256k1 as
// P' = ((k + 2^BITS) mod n) * G. The trace cost of this statement is the
// trace cost of one full k*G: BITS doublings + BITS conditional additions.
//
// ==============================  THE AIR  ===================================
//
// Trace: N rows x 820 columns, N/8 blocks of 8 rows. Blocks 0..B-2 are
// double-and-add steps (MSB-first, always-add-then-select); block B-1 is the
// read-out block (its chains compute one further discarded step; its select
// into the wrapped row 0 is excluded exactly like STK2's F2 last-row
// exclusion). Row roles within a block (r == j mod 8), with the accumulator
// (X, Y), lambda (L), inverse (I) and step outputs (X3,Y3) = 2*(X,Y),
// (X4,Y4) = 2*(X,Y) + G as 16x16-bit-limb register banks:
//
//   role 0  DBL-lambda   L*(2Y) - 3*X*X            == 0 (mod p256), fresh L
//   role 1  DBL-x        L*L - (2X + X3)           == 0,            fresh X3
//   role 2  DBL-y        L*(X - X3) - (Y + Y3)     == 0,            fresh Y3
//   role 3  ADD-inv      (Gx - X3)*I - 1           == 0,            fresh I
//   role 4  ADD-lambda   (Gy - Y3)*I - L           == 0,            fresh L
//   role 5  ADD-x        L*L - (X3 + Gx + X4)      == 0,            fresh X4
//   role 6  ADD-y        L*(X3 - X4) - (Y3 + Y4)   == 0,            fresh Y4
//   role 7  SELECT       next.X = b*X4 + (1-b)*X3, next.Y likewise; b^2 = b
//
// Every "== 0 (mod p256)" is a NON-NATIVE CARRY CHAIN over 16-bit limbs:
// the relation A*B - D - r + OFS*p256 = q'*p256 checked as 33 position
// constraints t_k + c_{k-1} = 2^16 * c_k with a per-row quotient q' (17
// limbs, < 2^260) and 32 offset carries (|c| < 2^23), where OFS = 2^258
// keeps the left side non-negative. All freshly-introduced values (the
// fresh register, q', the carries) are range-checked by BASE-4 CRUMB
// decomposition: dedicated crumb columns satisfy v(v-1)(v-2)(v-3) = 0 on
// EVERY row (the framework has no lookup argument, so range checks must be
// algebraic; degree 4 is within the profile's MAX_CONSTRAINT_DEGREE 8).
// Because every ranged cell is < 2^24 and every position sum is < 2^41 << p
// (Goldilocks), the position constraints lift from Fp to Z, so the chain
// telescopes to the exact integer identity and hence the mod-p256 relation.
//
// Constraint-activation domains are PERIODIC (the STK2 discipline): role-j
// constraints vanish on {rows == j mod 8}, whose vanishing polynomial is the
// closed form x^{N/8} - w^{jN/8}; crumb/recomposition constraints are
// every-row (Z_H = x^N - 1); the select transition is role-7 with the last
// row excluded via an (x - w^{N-1}) numerator factor (the F2 pattern).
// Boundary constraints pin (X, Y) at row 0 to G and at row N-1 to P'.
//
// Curve membership is inductive: (X,Y) starts at G (boundary), and each
// step's chains force exact secp256k1 doubling/addition formulas mod p256,
// so every accumulator value is on the curve; no separate curve check is
// needed. y = 0 cannot occur (secp256k1 has no 2-torsion). KNOWN
// COMPLETENESS GAP (spike-accepted, noted for the full build): the
// always-add chain requires acc != +-G at every step, so scalars whose
// intermediate accumulator hits +-G are unprovable (the statement becomes
// unsatisfiable, never unsound); production would randomize the blinding
// point per proof or use complete formulas.
//
// Soundness note on non-canonical residues: chain outputs are range-checked
// to < 2^256 but not to < p256, so a value may be represented mod p256
// non-canonically. All in-circuit algebra is mod-p256 correct regardless;
// the row N-1 boundary compares against the CANONICAL P' limbs, so a
// non-canonical final representative simply fails the boundary (fail-closed).
//
// ============================  MEASUREMENT  =================================
//
// One scalar-mult bit-step = 8 rows; one full k*G = N = 2^12 rows (511 bits
// with leading-zero padding) x 820 columns. The proof uses the identical
// serialization/commitment/FRI/query machinery as STK2, so proof size,
// proving time and memory are directly comparable to seed_stark.cpp's
// measured 2^18 x 12 baseline. See qsave_secp_air_tests.cpp for the
// measurement harness (QSAVE_SECP_AIR_MEASURE=1).
//
// MEASURED (8 Aug 2026; Mac17,6, 18 cores, 128 GB; prover <= 16 threads,
// verifier single-threaded; RelWithDebInfo; 3 vectors = the two
// BIP32-fixture keys + k=1, every claimed point locked to libsecp256k1):
//   trace                       : 4096 rows x 820 cols = 3,358,720 cells
//                                 (baseline 2^18 x 12 = 3,145,728 cells)
//   constraints                 : 1595 transition/local + 64 boundary,
//                                 max degree 4; FRI layers 11
//   proof size (exact, all runs): 352,241 B (344.0 KiB)
//                                 (baseline 289,449 B; ratio 1.22 — 50.3%
//                                 of the proof is 27 x 820-column openings)
//   prove, one full 256-bit k*G : 112.5 / 114.4 / 121.3 s (median 114.4 s;
//                                 a 4th dump-run sample: 124.2 s)
//                                 (baseline 2^18 trace: 506-513 s)
//   prover peak RSS             : 3.40 GiB   (baseline 9.86 GiB)
//   consensus verify core       : 153-157 ms (baseline 173-236 ms)
//   verify-only process max RSS : 13.3 MiB (deserialize + core verify, no
//                                 prover in the process)
//   unit shape (2^9, 63-bit)    : ~11 s prove (test-suite shape)
// The exact-length assertion (proof bytes == SecpProofExactLength(2^12))
// held on every run.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_SECP_AIR_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_SECP_AIR_H

#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/stark_common.h>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace QSAVE::seedproof::secpspike {

/** Magic bytes identifying a spike secp-AIR proof: "STKE" (STK-EC). */
static constexpr uint8_t SECP_PROOF_MAGIC[4] = {'S', 'T', 'K', 'E'};
static constexpr uint8_t SECP_PROOF_VERSION = 0x01;

//! STK2 soundness profile, shared (apples-to-apples with the 2^18
//! measurement): blowup 128, 27 without-replacement queries, 16-bit grinding.
static constexpr uint32_t SECP_BLOWUP_FACTOR = stark::REQUIRED_BLOWUP_FACTOR;
static constexpr uint32_t SECP_NUM_QUERIES = stark::REQUIRED_NUM_QUERIES;
static constexpr uint32_t SECP_GRINDING_BITS = stark::GRINDING_BITS;

//! Rows per double-and-add step (roles 0..7 above).
static constexpr uint32_t SECP_ROWS_PER_STEP = 8;

// ----- Column layout (see the role table above) -----
static constexpr uint32_t COL_X = 0;     //!< accumulator x (16 limbs)
static constexpr uint32_t COL_Y = 16;    //!< accumulator y (16 limbs)
static constexpr uint32_t COL_L = 32;    //!< lambda: dbl rows 0-2, add rows 4-6
static constexpr uint32_t COL_I = 48;    //!< (Gx - X3)^{-1} rows 3-4
static constexpr uint32_t COL_X3 = 64;   //!< doubled x
static constexpr uint32_t COL_Y3 = 80;   //!< doubled y
static constexpr uint32_t COL_X4 = 96;   //!< added x
static constexpr uint32_t COL_Y4 = 112;  //!< added y
static constexpr uint32_t COL_B = 128;   //!< scalar bit (read at role 7)
static constexpr uint32_t COL_Q = 129;   //!< quotient q' limbs (17)
static constexpr uint32_t COL_C = 146;   //!< offset carries (32)
static constexpr uint32_t COL_FCR = 178; //!< fresh-value crumbs (16x8 = 128)
static constexpr uint32_t COL_QCR = 306; //!< q' crumbs (16x8 + 2 = 130)
static constexpr uint32_t COL_CCR = 436; //!< carry crumbs (32x12 = 384)
static constexpr uint32_t SECP_NUM_COLUMNS = 820;

static constexpr uint32_t SECP_NUM_LIMBS = 16;    //!< 16-bit limbs per field elt
static constexpr uint32_t SECP_Q_LIMBS = 17;      //!< quotient limbs
static constexpr uint32_t SECP_NUM_CARRIES = 32;  //!< carry cells per chain
static constexpr uint32_t SECP_CHAIN_POSITIONS = 33;
static constexpr uint64_t SECP_CARRY_OFFSET = 1ULL << 23; //!< carries stored c+2^23
static constexpr uint32_t SECP_CARRY_CRUMBS = 12;         //!< 24-bit ranged

//! Trace bounds: the shape is a power of two >= 2 blocks; production = 2^12
//! (511-bit scalar = one full 256-bit k*G with headroom), unit shape 2^9.
static constexpr uint32_t SECP_MIN_TRACE_LENGTH = 1u << 6;
static constexpr uint32_t SECP_MAX_TRACE_LENGTH = 1u << 12;
static constexpr uint32_t SECP_TRACE_LENGTH_PRODUCTION = 1u << 12;
static constexpr uint32_t SECP_TRACE_LENGTH_UNIT = 1u << 9;

//! Scalar bits proved at a trace length: one bit-step per block, minus the
//! read-out block.
inline uint32_t SecpScalarBits(uint32_t trace_length)
{
    return trace_length / SECP_ROWS_PER_STEP - 1;
}

//! Deserialized spike proof. Field order == serialized order.
struct SecpStarkProof {
    uint32_t trace_length{0};
    uint32_t num_columns{0};
    uint32_t blowup_factor{0};
    uint32_t num_queries{0};
    uint32_t fri_layers{0};
    uint64_t grinding_nonce{0};

    //! Public journal: the claimed result point P' (affine, canonical),
    //! 32-byte big-endian x then y.
    std::array<unsigned char, 64> point{};

    std::array<stark::Fp, stark::POSEIDON_CAPACITY> trace_commitment{};
    std::array<stark::Fp, stark::POSEIDON_CAPACITY> constraint_commitment{};
    std::vector<std::vector<stark::Fp>> ood_trace_evals; //!< [2][num_columns]
    std::vector<stark::Fp> ood_constraint_evals;         //!< [1]
    std::vector<std::array<stark::Fp, stark::POSEIDON_CAPACITY>> fri_commitments;
    std::vector<stark::Fp> fri_final_coeffs;
    std::vector<stark::QueryProof> queries;
};

//! Exact serialized proof byte length for a trace length (pure function; the
//! whole payload is fixed once the trace length is). 0 for invalid lengths.
uint64_t SecpProofExactLength(uint32_t trace_length);

//! Deserialize; validates all pinned parameters and rejects trailing bytes.
bool DeserializeSecpProof(std::span<const unsigned char> data, SecpStarkProof& proof);

//! PROVE (spike; not on the consensus path). `k32` is the 32-byte big-endian
//! scalar witness with fewer than SecpScalarBits(trace_length) significant
//! bits; `binding32` is a 32-byte transcript binding (the PPIH discipline,
//! kept for shape parity). On success returns the serialized proof and writes
//! the claimed P' = (2^BITS + k)*G to `point_out` (x||y, 32+32 big-endian).
//! Fails closed (empty) on any internal inconsistency, including a failed
//! native evaluation of every AIR constraint over the built trace.
std::vector<unsigned char> ProveSecpSpike(std::span<const unsigned char> k32,
                                          std::span<const unsigned char> binding32,
                                          uint32_t trace_length,
                                          std::array<unsigned char, 64>& point_out);

//! VERIFY a deserialized spike proof against its public point and the binding
//! digest. Full Fiat-Shamir replay, OOD composition identity (all constraint
//! families with closed-form vanishing polynomials), Merkle paths, FRI + the
//! final degree bound, and grinding. Deterministic; fail-closed.
bool VerifySecpProofCore(const SecpStarkProof& proof,
                         std::span<const unsigned char> binding32);

//! Constraint-count statistics for the measurement report (pure function).
struct SecpAirStats {
    uint32_t num_columns;
    uint32_t transition_constraints; //!< all non-boundary constraint instances
    uint32_t boundary_constraints;
    uint32_t max_constraint_degree;
    uint32_t rows_per_step;
};
SecpAirStats GetSecpAirStats();

// ============================================================================
// Out-of-circuit secp256k1 helpers, exposed for the witness generator and the
// vector-locking tests (NOT an in-circuit implementation; libsecp256k1 stays
// the independent ground truth the tests compare against).
// ============================================================================

//! 256-bit unsigned integer, little-endian 64-bit words.
struct U256 {
    std::array<uint64_t, 4> w{};
    bool operator==(const U256& o) const { return w == o.w; }
};

U256 U256FromBytesBE(std::span<const unsigned char> be32);
void U256ToBytesBE(const U256& v, unsigned char out[32]);

//! secp256k1 base-field arithmetic mod p256 = 2^256 - 2^32 - 977.
U256 AddModP(const U256& a, const U256& b);
U256 SubModP(const U256& a, const U256& b);
U256 MulModP(const U256& a, const U256& b);
U256 InvModP(const U256& a); //!< Fermat; a must be non-zero mod p256

//! Affine point (never infinity in this spike's ladder).
struct AffinePoint {
    U256 x, y;
};

//! The secp256k1 generator (SEC 2 constants, hard-coded).
AffinePoint SecpGenerator();

//! 2*P (P.y != 0 assumed — always true on secp256k1).
AffinePoint PointDouble(const AffinePoint& p);

//! P + Q for P.x != Q.x; returns false (and leaves out untouched) if
//! P.x == Q.x (the spike's completeness edge).
bool PointAdd(const AffinePoint& p, const AffinePoint& q, AffinePoint& out);

} // namespace QSAVE::seedproof::secpspike

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_SECP_AIR_H
