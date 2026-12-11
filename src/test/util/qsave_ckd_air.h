// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE seed-derivation clause-2: the BIP32 MASTER NODE and the
// hardened CHILD-KEY-DERIVATION HMAC, both derived in-circuit from a
// private-witness wallet seed.
//
// This is the clause-2 root (the master-node derivation) composed with the hardened
// CKD HMAC producing I'. It proves, inside ONE STK2 STARK:
//
//     I     = HMAC-SHA512("Bitcoin seed", wallet_seed)      (BIP32 master)
//     I_L   = I[0..31]   (master private key = k_par)   PRIVATE
//     I_R   = I[32..63]  (master chain code = c_par)    PRIVATE
//     master validity:  parse256(I_L) < n  AND  I_L != 0    (n = secp256k1 order)
//     I'    = HMAC-SHA512(c_par, 0x00 || k_par || ser32(index))   (hardened CKD)
//     I_L'  = I'[0..31]  (HMAC-left, the intermediate BEFORE the mod-n add)
//     I_R'  = I'[32..63] (child chain code)
//
// with `wallet_seed` PRIVATE (never journaled) AND the master node PRIVATE
// too. The HMAC half stops at I'; the add-with-reduce columns then form the child
// key k_i = (parse256(I_L') + k_par) mod n, and the journal carries (seed_len,
// index, k_i, I_R') (see CkdStarkProof below). A verifying proof establishes that
// (k_i, I_R') is the hardened child of the BIP32 master node of a seed the
// prover holds, with a valid non-zero master < n.
//
// HMAC-SHA512(key, msg) is SHA-512(opad-key || SHA-512(ipad-key || msg)). The
// master (b0..b3) reuses the hkdf_air HKDF extract half with key "Bitcoin seed"; the
// CKD (b4..b7) is a SECOND HMAC whose key is the private c_par (carried in the
// CPAR register) and whose message is the byte-shifted 0x00||k_par||index (k_par
// from the KPAR register). The KPAR/CPAR registers are anchored at row 464 to
// the (now private) b3.Hout master bus and held forward; b5's Hin=b4.Hout and
// b7's Hin=b6.Hout chain PRIVATELY; b5.Hout feeds b7 over the reused MBUSA
// digest bus. The mod-n validity gadget stays on b3's gap (the parent must be
// valid). The fp4 lanes / Poseidon commitment remain DROPPED.
//
// Like sha_air, hkdf_air and secp_air this is a MEASUREMENT + LOCK gadget: no IQSAVEVerifier adapter,
// no auth modes, no profile entry, no activation path; stark/ and verify.cpp
// are untouched, and this is a NEW self-contained file (hkdf_air/commit_air/
// statement.cpp are not modified). Same Goldilocks/Poseidon FRI stack (blowup
// 128, 27 without-replacement queries, 16-bit grinding).
//
// =====================  WHAT IS PROVED (honest scope)  ======================
//
// The derivation is TWO HMAC-SHA512s over 4 SHA-512 compressions, laid out as 8
// consecutive 128-row blocks (1024 rows) in ONE trace:
//
//   b0  inner ipad block   M = ("Bitcoin seed"||0..) ^ 0x36..     PUBLIC
//   b1  inner seed block   M = wallet_seed || sha-pad             PRIVATE
//   b2  outer opad block   M = ("Bitcoin seed"||0..) ^ 0x5c..     PUBLIC
//   b3  outer digest blk   M = inner_digest || pad          words 0-7 PRIV
//        + gap row 80 (global 464): the mod-n validity gadget over the master
//          I_L, read off the held HOUT bus; b3.Hout = master, PRIVATE now, and
//          the KPAR/CPAR registers anchor to it here.
//   b4  CKD inner ipad     M = (c_par^0x36) words 0-3 PRIV, 0x36.. 4-15 PUBLIC
//   b5  CKD data block     M = 0x00||k_par||index||pad     words 0-4 PRIV
//        + row 4 (global 644): the byte-shift gadget binds M0..M4 to KPAR.
//   b6  CKD outer opad     M = (c_par^0x5c) words 0-3 PRIV, 0x5c.. 4-15 PUBLIC
//   b7  CKD outer digest   M = b5.Hout || pad             words 0-7 PRIV
//        + gap row 80 (global 976): b7.Hout = I' = I_L'||I_R', pinned PUBLIC.
//
// Public Hin pins: b0,b1,b2,b3 (master, verifier-computable from the public
// key blocks) and b4,b6 (CKD ipad/opad, Hin=IV). PRIVATE chaining: b5.Hin=
// b4.Hout, b7.Hin=b6.Hout (hkdf_air C9/C10, with the d/h canonicity binding).
// MBUSA carries BOTH digest handoffs (b1.Hout->b3, b5.Hout->b7).
//
//  * PRIVATE SLIDING-WINDOW SCHEDULE (hkdf_air's WIN[0..16] shift register), the
//    committed HIN/HOUT chaining with Davies-Meyer feed-forward, the single
//    MBUSA identity bus carrying b1.Hout into b3's first 8 message words, the
//    last-round a'/e' range binding, and the gap-cell zeroing are all
//    inherited unchanged from hkdf_air's extract half.
//
//  * mod-n VALIDITY GADGET (new, standalone/reusable — the hardened master circuit composes an
//    add-with-reduce on top). On b3's gap row 464, selector selMODN: read I_L
//    as 8 big-endian 32-bit limbs a[0..7] off the held HOUT bus; base-4 crumb
//    decompose each a[k] and each borrow-subtraction diff limb (which also
//    RANGE-CHECKS I_L canonical < 2^256); the LSB->MSB borrow chain
//    a[k]-n[k]-bor_in+2^32*bor_out-diff[k]=0 with the final borrow (out of the
//    MSB) pinned == 1 IS the statement parse256(I_L) < n; a single
//    (sum_k a[k]*inv[k]) - 1 = 0 witnesses I_L != 0. The gadget's columns are
//    zeroed on every other row (no free inert cell).
//
//  * KPAR/CPAR REGISTERS. Two private held registers (8 limb cols each)
//    carry the now-private master I_L/I_R forward: pinned 0 on rows <= 463,
//    ANCHORED at row 464 to b3.Hout words 0..3 / 4..7, then HELD to row 1023,
//    so k_par/c_par are readable at every b4..b7 row.
//
//  * CPAR-SOURCED ipad/opad KEY LOAD. At b4/b6 key-load rows 0..3, bank 6
//    is bit-decomposed and pinned to CPAR word j; WIN[0] is its ^0x36 / ^0x5c
//    re-key (hkdf_air's loadA36 pattern, sourcing the CPAR register not a bus).
//    Words 4..15 of the key block are the public pad.
//
//  * BYTE-SHIFT MESSAGE GADGET (novel). On b5 row 4 (global 644) the WIN
//    shift register exposes M0..M4 as WIN[4..0] at once, so the whole byte-
//    shifted 0x00||k_par||index binding is one row: lo8_k = KPAR word k & 0xFF
//    (range-checked by 4 base-4 crumbs), then M0*2^8+lo8_0 = Wk0,
//    (M1-lo8_0*2^56)*2^8+lo8_1 = Wk1, ... , and M4 = lo8_3*2^56 + index*2^24 +
//    0x80*2^16 (index=0x80000000 and the 0x80 pad baked as 2^55/2^23). All terms
//    < 2^64 < p (no wrap). Message-word canonicity is inherited from the
//    schedule's A6 recomposition and closed by the I_R' output pin. LO8/LO8CR are
//    zeroed off-row.
//
// Max degree 4 (base-4 crumb booleanity; the SHA core is <= degree 4 without
// the Poseidon block), inside the profile's MAX_CONSTRAINT_DEGREE 8.
//
// Ground truth: statement.cpp's DeriveBip32Path (CHMAC_SHA512- and
// libsecp256k1-locked; itself fixture-locked to seedproof_vectors bip32) — the
// prover fails closed if its in-trace master, master validity, or CKD output
// disagrees. NOTE: DeriveBip32Path exposes only the child chain_code (I_R') and
// the POST-add child key; the intermediate I_L' is NOT exposed (statement.cpp is
// frozen), so I_L' locks against an INDEPENDENT CHMAC_SHA512(c_par,
// 0x00||k_par||index) recompute in the prover cross-check, and I_R' locks
// against DeriveBip32Path's child chain code.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_CKD_AIR_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_CKD_AIR_H

#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/stark_common.h>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace QSAVE::seedproof::ckdair {

//! Magic bytes identifying a master-derivation proof: "STKM" (STK-Master).
static constexpr uint8_t CKD_PROOF_MAGIC[4] = {'S', 'T', 'K', 'M'};
static constexpr uint8_t CKD_PROOF_VERSION = 0x01;

//! Shared STK2 soundness profile (apples-to-apples with sha_air, hkdf_air and secp_air).
static constexpr uint32_t CKD_BLOWUP_FACTOR = stark::REQUIRED_BLOWUP_FACTOR;
static constexpr uint32_t CKD_NUM_QUERIES = stark::REQUIRED_NUM_QUERIES;
static constexpr uint32_t CKD_GRINDING_BITS = stark::GRINDING_BITS;

//! Fixed shape: 8 SHA-512 blocks x 128 rows. b0..b3 = the master HMAC (inner
//! ipad/seed, outer opad/digest); b4..b7 = the hardened CKD HMAC (inner
//! ipad(c_par)/data(0x00||k_par||index), outer opad(c_par)/digest) producing I'.
static constexpr uint32_t CKD_TRACE_LENGTH = 1024;

//! Zero-knowledge blinding degree (inherited from hkdf_air). Each committed column
//! is masked with r_c(x)*(x^N - 1), deg(r_c) = CKD_BLIND_DEGREE. Must be:
//!   * >= the off-domain openings of any single column (2 OOD + 27 query = 29),
//!     so those openings are an information-theoretically random vector; and
//!   * small enough that the masked DEEP composition degree stays under
//!     MAX_CONSTRAINT_DEGREE*N: the base-4 crumb booleanity (degree 4) on a
//!     masked column of degree N+B is the dominant term, so deg(Q)=3N+4B must
//!     be < 8N, i.e. B < 5N/4. 64 sits with wide margin on both sides.
static constexpr uint32_t CKD_BLIND_DEGREE = 64;

//! Committed columns: sha_air's 578 SHA-512 columns + 98 composition columns
//! (WIN 34, HBUS 16, HOUT 16, FF carries 16, MBUSA 16) + 280 mod-n columns
//! (ILCR 128, NDIFF 8, NDCR 128, NBOR 8, NINV 8) = 956 (the master-node set; the mod-n
//! gadget is REPOINTED to validate the child key k_i by the add-with-reduce), then the hardened CKD HMAC
//! CKD columns (KPAR 8, CPAR 8, LO8 4, LO8CR 16 = 36 -> 992), then the add-with-reduce
//! add-with-reduce columns: SUM 8 + SUMCR 128 + SCAR 8 + GE 1 + SDIF 8 + SDCR
//! 128 + SBOR 8 + KI 8 + KBOR 8 + ILDF 8 + ILDCR 128 + ILBOR 8 = 449.
static constexpr uint32_t CKD_NUM_COLUMNS = 1441;

//! Public seed-length scope: [16, 111] bytes keeps the inner hash at exactly two
//! SHA-512 blocks (128 + L + 1 + 16 <= 256) and covers every BIP32/BIP39 seed
//! (128..512-bit master seeds, 64-byte BIP39 seeds).
static constexpr uint32_t CKD_MIN_SEED_LEN = 16;
static constexpr uint32_t CKD_MAX_SEED_LEN = 111;

//! Deserialized master-derivation proof. Field order == serialized order.
struct CkdStarkProof {
    uint32_t trace_length{0};
    uint32_t num_columns{0};
    uint32_t blowup_factor{0};
    uint32_t num_queries{0};
    uint32_t fri_layers{0};
    uint64_t grinding_nonce{0};

    //! Public journal: seed length, hardened child index, child private
    //! key k_i = (parse256(I_L') + k_par) mod n, child chain code I_R'. (The
    //! add-with-reduce completes the CKD by adding k_par mod n and journals the
    //! reduced child key k_i; the intermediate I_L' is internal.)
    uint16_t seed_len{0};
    uint32_t index{0x80000000u};   //!< hardened child index (>= 2^31)
    std::vector<unsigned char> il; //!< 32 bytes (k_i — child private key, reduced)
    std::vector<unsigned char> ir; //!< 32 bytes (I_R' — child chain code)

    std::array<stark::Fp, stark::POSEIDON_CAPACITY> trace_commitment{};
    std::array<stark::Fp, stark::POSEIDON_CAPACITY> constraint_commitment{};
    std::vector<std::vector<stark::Fp>> ood_trace_evals; //!< [2][num_columns]
    std::vector<stark::Fp> ood_constraint_evals;         //!< [1]
    std::vector<std::array<stark::Fp, stark::POSEIDON_CAPACITY>> fri_commitments;
    std::vector<stark::Fp> fri_final_coeffs;
    std::vector<stark::QueryProof> queries;
};

//! Exact serialized proof byte length. 0 for out-of-scope inputs.
uint64_t CkdProofExactLength();

//! Deserialize; validates all pinned parameters and rejects trailing bytes.
bool DeserializeCkdProof(std::span<const unsigned char> data, CkdStarkProof& proof);

//! PROVE (not on the consensus path) that the public (I_L, I_R) is the
//! BIP32 master node HMAC-SHA512("Bitcoin seed", wallet_seed) with a valid
//! non-zero I_L < n, `wallet_seed` a PRIVATE committed witness bound to
//! `binding32` (the 32-byte PPIH-slot transcript binding, shape parity with
//! sha_air, hkdf_air and secp_air/STK2). On success returns the serialized proof and writes I_L/I_R
//! to `il_out`/`ir_out`. The seed and inner digest never enter the journal or
//! any public column; secret-bearing scratch is cleansed on every return path.
//! Fails closed (empty) on any inconsistency, including a native cross-check of
//! the derivation and master validity against statement.cpp::DeriveBip32Path and
//! a full constraint evaluation over the built trace.
//! NOTE: `il_out`/`ir_out` carry the CHILD node — il_out = k_i =
//! (parse256(I_L') + k_par) mod n (the reduced child private key), ir_out = I_R'
//! (child chain code). The intermediate I_L' and the master are private. The
//! hardened index defaults to 0x80000000 (see ProveMasterDerivationIndexed).
std::vector<unsigned char> ProveMasterDerivation(std::span<const unsigned char> wallet_seed,
                                                 std::span<const unsigned char> binding32,
                                                 std::vector<unsigned char>& il_out,
                                                 std::vector<unsigned char>& ir_out);

//! As ProveMasterDerivation but at an explicit hardened `index` — used to
//! exercise the REDUCE PATH (a hardened index where parse256(I_L') + k_par >= n,
//! so the conditional subtract fires and k_i = s - n).
std::vector<unsigned char> ProveMasterDerivationIndexed(std::span<const unsigned char> wallet_seed,
                                                        std::span<const unsigned char> binding32,
                                                        uint32_t index,
                                                        std::vector<unsigned char>& il_out,
                                                        std::vector<unsigned char>& ir_out);

//! TEST-ONLY FAST DEBUG LOOP. Builds the public plan, witness plan, committed
//! trace, control columns and boundary set for `wallet_seed` at the hardened
//! `index`, then runs the native constraint self-check (CheckTrace) WITHOUT any
//! STARK proving. Returns true iff every selector*residual is zero and every
//! boundary cell matches, and writes the in-trace CKD output I_L'/I_R' to
//! `ilp_out`/`irp_out`. This is the primary circuit-arithmetic convergence loop
//! (compile + native check in seconds); the full prove/verify round-trip is the
//! final confirmation only. `index` != 0x80000000 exercises the wrong-index
//! negative (the b5 byte-shift bakes the hardened index 0x80000000).
bool SelfCheckTrace_TESTONLY(std::span<const unsigned char> wallet_seed,
                             std::span<const unsigned char> binding32,
                             uint32_t index,
                             std::vector<unsigned char>& ilp_out,
                             std::vector<unsigned char>& irp_out);

//! TEST-ONLY. The add-with-reduce ARITHMETIC, evaluated natively over the
//! SAME add/compare/reduce/borrow logic that fills the trace. Locks the isolated
//! invalid-child rule (I_L' >= n rejected; k_i = 0 rejected) and the reduce path
//! (ge, k_i = s - ge*n), independent of the SHA core.
struct ReduceResult {
    bool ilp_lt_n{false};              //!< ilbor[0] == 1  <=>  parse256(I_L') < n
    bool ge{false};                    //!< s = I_L' + k_par >= n (the reduce fired)
    bool ki_nonzero{false};            //!< k_i != 0 (the invalid-child zero rule)
    std::vector<unsigned char> ki;     //!< 32 bytes, the reduced child key k_i
};
ReduceResult ReduceCheck_TESTONLY(std::span<const unsigned char> ilp32,
                                  std::span<const unsigned char> kpar32);

//! TEST-ONLY ADVERSARIAL PROVER (mod-n / journal negative). Builds a complete,
//! well-formed proof whose committed witness is the honest master derivation of
//! `wallet_seed` but whose PUBLIC journal / b3.Hout boundary / mod-n gadget all
//! claim the FORCED (`forced_il32`, `forced_ir32`) master. It runs the full
//! pipeline (transcript, boundary and grinding are built for the FORCED master)
//! and deliberately skips the prover's fail-closed self-check, so rejection can
//! only come from the VERIFIER's in-circuit checks (the b3.Hout boundary and,
//! for an out-of-range or zero forced I_L, the mod-n final-borrow / nonzero
//! constraints). Never wired anywhere else.
std::vector<unsigned char> ProveMasterDerivationForged_TESTONLY(
    std::span<const unsigned char> wallet_seed,
    std::span<const unsigned char> forced_il32,
    std::span<const unsigned char> forced_ir32,
    std::span<const unsigned char> binding32);

//! TEST-ONLY. Identical to ProveMasterDerivation but with the trace
//! blinding DISABLED. Exists solely so the ZK tests can contrast the leaky and
//! blinded pipelines. Never wired anywhere else.
std::vector<unsigned char> ProveMasterDerivationUnblinded_TESTONLY(
    std::span<const unsigned char> wallet_seed,
    std::span<const unsigned char> binding32,
    std::vector<unsigned char>& il_out,
    std::vector<unsigned char>& ir_out);

//! TEST-ONLY. Builds a well-formed production-shape proof but adds `delta` to the
//! committed cell (row, col) and SKIPS the prover self-check, so rejection can
//! only come from the VERIFIER. Exists so the malleability test (and the
//! mod-n borrow-cell test) can show a mutated committed cell is rejected.
std::vector<unsigned char> ProveMasterDerivation_CellMutate_TESTONLY(
    std::span<const unsigned char> wallet_seed,
    std::span<const unsigned char> binding32,
    uint32_t row, uint32_t col, uint64_t delta);

//! TEST-ONLY. The mask key derivation, exposed so a test can prove the key
//! absorbs the FULL statement (binding, seed_len, I_L, I_R) and the seed.
std::array<unsigned char, 64> DeriveBlindKey_TESTONLY(
    std::span<const unsigned char> wallet_seed,
    std::span<const unsigned char> binding32,
    uint32_t seed_len,
    std::span<const unsigned char> il,
    std::span<const unsigned char> ir);

//! TEST-ONLY. The Fiat-Shamir out-of-domain point and the LDE query points a
//! verifier derives for a given proof, so a test can pair them with the column
//! openings the proof already carries and run the linear-algebra hiding check.
struct CkdOodQueryPoints {
    stark::Fp z{};
    stark::Fp z_g{};
    std::vector<stark::Fp> query_x; //!< num_queries LDE points, in query order
};
bool ComputeOodAndQueryPoints_TESTONLY(const CkdStarkProof& proof,
                                       std::span<const unsigned char> binding32,
                                       CkdOodQueryPoints& out);

//! TEST-ONLY. The standalone mod-n gadget's ARITHMETIC, evaluated natively over
//! the SAME borrow-subtraction and nonzero logic that fills the trace columns.
//! `lt_n` == (parse256(il32) < n), `nonzero` == (il32 != 0). This is the
//! isolated in-circuit rule (crumb range + borrow chain + inv), independent of
//! the SHA core, so the "I_L >= n" and "I_L = 0" rejections can be locked
//! directly.
struct ModNResult {
    bool lt_n{false};
    bool nonzero{false};
};
ModNResult ModNCheck_TESTONLY(std::span<const unsigned char> il32);

//! TEST-ONLY. Landmarks the mod-n / master-output gadget occupies: the global
//! row holding I on the held HOUT bus (where the mod-n gadget and the b3.Hout
//! boundary pins sit) and the first mod-n column.
struct CkdMasterLayout {
    uint32_t row_master; //!< global row of b3.Hout on the held bus (mod-n row)
    uint32_t col_nbor0;  //!< the final-borrow committed column (pinned == 1)
};
CkdMasterLayout CkdMasterLayout_TESTONLY();

//! VERIFY a deserialized master-derivation proof. Recomputes every public
//! control column and boundary value from (seed_len, I_L, I_R) and the binding,
//! then runs the full Fiat-Shamir replay, the OOD composition identity, Merkle
//! paths, FRI + final degree bound and grinding. Fail-closed.
bool VerifyMasterDerivationProofCore(const CkdStarkProof& proof,
                                     std::span<const unsigned char> binding32);

// ===========================================================================
// The seg-2 NON-HARDENED CKD/HMAC AIR (native-green pass; no STARK
// round-trip). A STANDALONE 4-block (512-row) CKD HMAC over the SAME committed
// column layout and the SAME selector-driven EmitConstraints as the hardened master circuit's hardened
// path (ADDITIVE — the hardened b0..b7 path, ProveMasterDerivation*, and the
// existing tests are untouched), proving ONE non-hardened BIP32 step m/0'/1:
//
//   P     = k_par * G                 (parent pubkey, PUBLIC; seg-1 output)
//   serP  = SerpCompressed(P)         (33-byte SEC compressed, PUBLIC input)
//   I     = HMAC-SHA512(c_par, serP || ser32(index))   (index < 2^31)
//   I_L   = I[0..31], I_R = I[32..63] (child chain code I_R', PUBLIC)
//   k_i   = (parse256(I_L) + k_par) mod n              (child priv, PUBLIC)
//   reject: I_L >= n  OR  k_i == 0    (invalid-child rule)
//
// The parent key k_par is a PRIVATE witness (NOT re-derived from a seed here —
// that is seg-0's job). It is bound to the shared PUBLIC commitment
//   C_k = Poseidon(pack8_BE(k_par)) == AuthorityCommitment(k_par)
// by the EXISTING Poseidon C_k gadget (eccomplete::CkGadgetOverScalar,
// reused verbatim); the segment verifier checks seg0.C_k == seg1.C_k
// == seg2.C_k and that seg1.P feeds seg2's serP, so k_i == k == k_par is forced.
//
// Distinctions from the hardened master circuit's hardened path (all ADDITIVE, none destructive):
//  * message = serP(P) || ser32(index) (37B, the WHOLE data block is PUBLIC), so
//    the byte-shift/KPAR-binding gadget is DROPPED (LO8/LO8CR stay inert 0);
//  * k_par/c_par are direct held-register witnesses (anchored at row 0), NOT the
//    b3.Hout master bus (so there is no seed / master node in the seg-2 trace);
//  * index is non-hardened (< 2^31), M4 carries serP byte 32 || index || 0x80.
//
// DEFERRED to the STARK-prove pass (trace blinding, as for the k*G segment): the new committed
// SECRET lanes that MUST be masked by DeriveBlindKey/BlindColumn at prove time
// are the private CKD SHA lanes (b0..b3 bit banks / WIN schedule / HIN-HOUT /
// MBUSA / T1/T2/carries), the KPAR/CPAR registers, the add-with-reduce lanes
// (SUM/SUMCR/SCAR/GE/SDIF/SDCR/SBOR/KI/KBOR/ILDF/ILDCR/ILBOR) and the mod-n
// lanes (ILCR/NDIFF/NDCR/NBOR/NINV) over k_i, PLUS every Poseidon C_k STATE+SBOX
// lane (the C_k preimage k_par). The journal fields (serP, index, k_i, I_R', C_k)
// stay PUBLIC. This native pass reaches CheckTrace-green + the negatives only.

//! Result of the seg-2 native check. Native-green ==
//! built && sha_check_passed && serp_msg_bound && ck_rounds_ok && ck_input_bound
//! && ck_output_bound && child_locked && ck_matches_ref.
struct Seg2NativeResult {
    bool built{false};           //!< plan/witness/trace all constructed, fail-closed cross-checks held
    bool sha_check_passed{false};//!< seg-2 CheckTrace: EVERY selector*residual == 0 + boundary pins
    bool serp_msg_bound{false};  //!< b1 data-block message words == serP(P) || ser32(index) || SHA pad
    bool ck_rounds_ok{false};    //!< in-circuit Poseidon C_k rounds all hold (existing gadget)
    bool ck_input_bound{false};  //!< C_k gadget row-0 rate lanes == pack8_BE(KPAR register)
    bool ck_output_bound{false}; //!< C_k gadget output == journal C_k (Poseidon OUTPUT)
    bool child_locked{false};    //!< k_i/I_R' == NonHardenedChild(k_par,c_par,index) (ground-truth oracle)
    bool ck_matches_ref{false};  //!< journal C_k == ComputeCk(k_par) == AuthorityCommitment(k_par)
    std::array<unsigned char, 32> child_priv{};  //!< k_i (journal)
    std::array<unsigned char, 32> child_chain{}; //!< I_R' (journal)
    std::array<unsigned char, 32> ck{};          //!< C_k (journal, PUBLIC commitment)
    std::array<unsigned char, 33> serp{};        //!< serP(P) (journal, PUBLIC message input)
    uint32_t rows{0};
    uint32_t columns{0};
};

//! TEST-ONLY FAST DEBUG LOOP (native, no STARK): build the seg-2 non-hardened
//! CKD/HMAC AIR for parent (k_par, c_par) at non-hardened `index` (< 2^31), run
//! the native CheckTrace + the existing C_k gadget + all bindings, and cross-check
//! the child against NonHardenedChild. Fail-closed. This is the primary
//! convergence surface (compile + native check in ms).
Seg2NativeResult SelfCheckSeg2NonHardened_TESTONLY(std::span<const unsigned char> k_par32,
                                                   std::span<const unsigned char> c_par32,
                                                   uint32_t index);

//! TEST-ONLY malleability negative: build a VALID seg-2 trace, add `delta` to the
//! committed cell (row, col), and rerun the seg-2 CheckTrace. Returns true iff it
//! REJECTS (the required result) — so a tampered message word, a forged child k_i,
//! or a mutated mod-n/add-with-reduce cell is verifier-caught. Fail-closed.
bool Seg2CellMutateRejected_TESTONLY(std::span<const unsigned char> k_par32,
                                     std::span<const unsigned char> c_par32,
                                     uint32_t index, uint32_t row, uint32_t col, uint64_t delta);

//! TEST-ONLY landmarks of the 4-block seg-2 trace (for the malleability tests).
struct Seg2Layout {
    uint32_t rows;        //!< 512
    uint32_t columns;     //!< CKD_NUM_COLUMNS (1441)
    uint32_t row_child;   //!< b3 gap: add-with-reduce + mod-n over k_i (464)
    uint32_t col_ki;      //!< COL_C2_KI: the journal child-key limbs
    uint32_t row_msg;     //!< b1 round 0 (128): first data-block message row (M0 in WIN[0])
    uint32_t col_win0;    //!< COL_WIN: message word M_j lane
};
Seg2Layout Seg2Layout_TESTONLY();

// ============================================================================
// CHAIN-VERIFIER GATING STEP — the HARDENED-path BOTH-ENDS C_k journal (an
// additive touch of the hardened master circuit). The chain verifier chains per-step BIP32 derivation proofs by
// PUBLIC C_k equalities (C_k = Poseidon(pack8_BE(key)), the single-permutation
// 0x02-profile gadget of the segment AIRs). For the chain to include the
// hardened step, the hardened master circuit (master -> m/0' hardened CKD) must journal a C_k at BOTH ends:
//
//   * C_k_parent = Poseidon(pack8_BE(k_par)) over the hardened PARENT key register
//     (COL_KPAR = the master I_L feeding the hardened child). Chains the hardened master circuit BACK to
//     the master (the seed-side endpoint).
//   * C_k_child  = Poseidon(pack8_BE(COL_C2_KI)) over the CHILD key OUTPUT register
//     (the k_i the mod-n add-with-reduce produced). Chains the hardened master circuit FORWARD into the non-hardened pair
//     (the m/0'/1 non-hardened step) — C_k_child is byte-identical to the seg-1/
//     seg-2 chain link (== ComputeCk(m/0' key)).
//
// Both keys are SECRET, so the commitment MUST be formed IN-CIRCUIT binding the
// secret wire -> public C_k journal field (a standalone segment reading a journal
// would leak the private key). This REUSES the EXISTING Poseidon C_k gadget
// (eccomplete::CkGadgetOverScalar) VERBATIM at each end — NO second/parallel
// Poseidon (a different gadget makes cross-step C_k equalities meaningless).
//
// PURE ADDITION: like the seg-2 gadget, the two C_k
// permutations are DECOUPLED sub-traces bound to the live derivation wires; the
// hardened b0..b7 derivation trace, its EmitConstraints, BuildBoundary, and every
// existing hardened-path test are BYTE-IDENTICAL and untouched. The added columns/rows
// are the two Poseidon C_k sub-traces (24 cols x 32 rows each) + the two journal
// fields + the two input/output bindings.
//
// input_bound ties EACH gadget's row-0 rate lanes to the
// LIVE derivation wire, not a free/auxiliary parallel input:
//   * PARENT: HardenedKparCkInputBound — pack8_BE lanes == COL_KPAR register (the
//     SAME wire the CKD HMAC / add-with-reduce consume as the parent) at ROW_CHILD.
//   * CHILD:  HardenedKiCkInputBound  — pack8_BE lanes == COL_C2_KI register (the
//     SAME wire the mod-n add-with-reduce OUTPUT) at ROW_CHILD.
// A recomposition-slack attack (C_k over a scalar != the bound register) fails
// input_bound at that end; a tampered journal C_k != ComputeCk(register-scalar)
// fails ck_matches_ref.
//
// DEFERRED to the STARK-prove pass (trace blinding, as for the segment AIRs): the new C_k
// Poseidon STATE+SBOX lanes of BOTH gadgets process the SECRET parent/child keys
// and MUST be masked by DeriveBlindKey/BlindColumn at prove time (trace blinding
// covers ALL new committed lanes, with a k-recovery negative there). The
// journal fields C_k_parent / C_k_child stay PUBLIC. This native pass reaches
// CheckTrace-green + input_bound + ck_matches_ref (both ends) + the negatives.

//! Result of the CHAIN-VERIFIER GATING both-ends C_k check over the hardened master circuit's HARDENED CKD trace.
//! Native-green == built && sha_check_passed && (parent gadget all true) &&
//! (child gadget all true), with ck_parent == ComputeCk(k_par) and ck_child ==
//! ComputeCk(k_i) (the seg-1/seg-2 chain link).
struct HardenedCkEndsResult {
    bool built{false};            //!< hardened plan/witness/trace built, fail-closed cross-checks held
    bool sha_check_passed{false}; //!< hardened CheckTrace: EVERY selector*residual == 0 + boundary pins
    // --- PARENT end: C_k over the hardened k_par (master I_L) register COL_KPAR ---
    bool p_rounds_ok{false};      //!< in-circuit Poseidon C_k_parent rounds all hold (existing gadget)
    bool p_input_bound{false};    //!< C_k_parent row-0 rate lanes == pack8_BE(COL_KPAR @ ROW_CHILD)
    bool p_output_bound{false};   //!< C_k_parent output == journal C_k_parent (Poseidon OUTPUT)
    bool p_matches_ref{false};    //!< journal C_k_parent == ComputeCk(k_par) == AuthorityCommitment
    // --- CHILD end: C_k over the child OUTPUT register COL_C2_KI (k_i) ---
    bool c_rounds_ok{false};      //!< in-circuit Poseidon C_k_child rounds all hold (existing gadget)
    bool c_input_bound{false};    //!< C_k_child row-0 rate lanes == pack8_BE(COL_C2_KI @ ROW_CHILD)
    bool c_output_bound{false};   //!< C_k_child output == journal C_k_child (Poseidon OUTPUT)
    bool c_matches_ref{false};    //!< journal C_k_child == ComputeCk(k_i) (the seg-1/seg-2 chain link)
    std::array<unsigned char, 32> ck_parent{}; //!< C_k_parent (journal, PUBLIC — chains BACK to the master)
    std::array<unsigned char, 32> ck_child{};  //!< C_k_child (journal, PUBLIC — chains FORWARD into the non-hardened pair)
    std::array<unsigned char, 32> k_par{};     //!< the in-trace hardened parent key (master I_L)
    std::array<unsigned char, 32> child_ki{};  //!< the in-trace child key k_i (COL_C2_KI output)
    uint32_t rows{0};
    uint32_t columns{0};
};

//! TEST-ONLY FAST DEBUG LOOP (native, no STARK) — the CHAIN-VERIFIER GATING both-ends C_k
//! journal over the hardened master circuit's HARDENED CKD trace. Builds the hardened trace for
//! `wallet_seed` at hardened `index` (the EXISTING SelfCheckTrace path, byte-for-
//! byte UNCHANGED), then runs the EXISTING Poseidon C_k gadget
//! (eccomplete::CkGadgetOverScalar, VERBATIM) at BOTH ends, each input-bound to the
//! SAME live derivation wire (COL_KPAR for the parent, COL_C2_KI for the child, at
//! ROW_CHILD). Native-green == every bool true, ck_parent == ComputeCk(k_par) and
//! ck_child == ComputeCk(k_i). ADDITIVE: no existing hardened column/constraint/
//! boundary/test is touched; the two C_k Poseidon sub-traces (secret preimages)
//! defer blinding to the STARK-prove pass. Fail-closed.
HardenedCkEndsResult SelfCheckHardenedCkEnds_TESTONLY(std::span<const unsigned char> wallet_seed,
                                                      std::span<const unsigned char> binding32,
                                                      uint32_t index);

//! TEST-ONLY LIVE-WIRE negative: build the hardened
//! trace, then run the existing C_k gadget over `wrong_scalar32` as an INTERNALLY
//! consistent input (commit == bind, so the gadget's OWN input_bound is true — a
//! "free/auxiliary parallel input"), and check that the LIVE-WIRE binding to the
//! derivation register REJECTS it at BOTH ends (pack8_BE(wrong) != COL_KPAR and !=
//! COL_C2_KI at ROW_CHILD). Returns true iff both ends reject — i.e. a C_k cannot
//! commit a value decoupled from the actually-derived parent/child key.
//! `wrong_scalar32` must differ from both k_par and k_i. Fail-closed.
bool HardenedCkWrongScalarRejected_TESTONLY(std::span<const unsigned char> wallet_seed,
                                            std::span<const unsigned char> binding32,
                                            uint32_t index,
                                            std::span<const unsigned char> wrong_scalar32);

// ============================================================================
// SEED<->AUTHORITY BINDING (clause-2 half) — the in-circuit C_seed gadget over
// ckd_air's b1 PRIVATE wallet-seed block. An additive touch of
// ckd_air: it reproduces the standalone reference ComputeCseed(wallet_seed)
// (cseed.h) EXACTLY, bound to the LIVE b1 seed the master derivation already
// consumes, and journals the shared commitment
//
//   C_seed = Poseidon([ DOMAIN_TAG_CSEED, Fp(seed_len), <injective BE-32 seed lanes> ])
//
// BOTH clause-2 (here) and clause-1 (hkdf_air) journal C_seed
// and are checked EQUAL at composition (anti-splice: the derivation-path seed IS
// the registered-authority seed).
//
// SINGLE-BLOCK for the 16-byte fixture (TV1): input = [tag, Fp(16), 4 lanes] = 6
// elements <= rate 8 -> a SINGLE Poseidon permutation. ARCHITECTED as the sponge's
// FIRST BLOCK (the sub-trace builder loops over rate-8 blocks; NBLK == 1 for TV1),
// extensible to the N-block 64-byte BIP39 case (not covered by this gadget).
//
// SOUNDNESS:
//  * LENGTH TIE: the Fp(seed_len) lane is tied to b1's sha-pad LENGTH word M15 =
//    (128+seed_len)*8 (NOT a free length input) -> a prover cannot use one length
//    in b1 and another in C_seed.
//  * ZERO-PAD != SHA-PAD: b1's message is wallet_seed || 0x80 || 0-pad || len64, so
//    b1 byte[seed_len] is 0x80 but C_seed's final partial lane zero-pads. The gadget
//    reads b1 seed bytes [0..seed_len) ONLY (message words M0..) and NEVER the
//    0x80/pad/len words; CseedPadLeakCaught_TESTONLY catches a pad byte leaking in.
//  * input_bound to the LIVE b1 seed: the seed-lane inputs are tied to the SAME b1
//    message-word cells the master HMAC consumes (bytes [0..seed_len)), the same
//    discipline as the chain verifier's HardenedKparCkInputBound.
//  * cseed_matches_ref: journal C_seed == ComputeCseed(wallet_seed) (== bf9f6543..
//    for TV1).
//
// PURE ADDITION: the C_seed permutation is a DECOUPLED
// sub-trace bound to the live b1 seed wires; the b0..b7 derivation trace, its
// EmitConstraints, BuildBoundary and every existing ckd_air test are BYTE-IDENTICAL
// and untouched. DEFERRED to the STARK-prove pass (trace blinding, as for the segment AIRs): the
// C_seed Poseidon STATE+SBOX lanes process the SECRET wallet_seed and MUST be masked
// by DeriveBlindKey/BlindColumn at prove time (+ a seed-recovery-on-openings
// negative). The journal C_seed / seed_len stay PUBLIC.

//! Result of the C_seed gadget over ckd_air's HARDENED b1 seed block.
//! Native-green == every bool true and cseed == ComputeCseed(wallet_seed).
struct CseedB1Result {
    bool built{false};             //!< hardened plan/witness/trace built, fail-closed cross-checks held
    bool sha_check_passed{false};  //!< hardened CheckTrace: EVERY selector*residual == 0 + boundary pins
    bool rounds_ok{false};         //!< in-circuit C_seed Poseidon rounds + inter-block absorption all hold
    bool input_bound{false};       //!< C_seed seed lanes == the LIVE b1 seed message words (bytes [0..seed_len))
    bool length_tie{false};        //!< the Fp(seed_len) lane == b1's sha-pad length word M15 (NOT a free input)
    bool output_bound{false};      //!< last-block output STATE[0..3] == fp4(journal C_seed) + inert tail zero
    bool cseed_matches_ref{false}; //!< journal C_seed == ComputeCseed(wallet_seed) (ground truth)
    std::array<unsigned char, 32> cseed{}; //!< C_seed (journal, PUBLIC commitment)
    uint32_t seed_len{0};
    uint32_t num_input_elems{0};   //!< 2 + ceil(seed_len/4)
    uint32_t num_blocks{0};        //!< ceil(num_input_elems / 8) (1 for the 16B TV1)
    uint32_t rows{0};
    uint32_t columns{0};
};

//! TEST-ONLY FAST DEBUG LOOP (native, no STARK) — the C_seed gadget over
//! ckd_air's b1 seed. Builds the hardened trace for `wallet_seed` at hardened
//! `index` (the EXISTING SelfCheckTrace path, byte-for-byte UNCHANGED), then builds
//! the C_seed Poseidon sub-trace (reusing the existing permutation) over the LIVE b1
//! seed, input-bound to the b1 message words, length-tied to b1's sha-pad length.
//! Native-green == every bool true and cseed == ComputeCseed(wallet_seed). ADDITIVE:
//! no existing hardened column/constraint/boundary/test is touched; the secret
//! C_seed sub-trace defers blinding to the STARK-prove pass. Fail-closed.
CseedB1Result SelfCheckCseedOverB1_TESTONLY(std::span<const unsigned char> wallet_seed,
                                            std::span<const unsigned char> binding32,
                                            uint32_t index);

//! TEST-ONLY LIVE-WIRE negative: build the hardened
//! trace, then assemble the C_seed input over `wrong_seed` (SAME length, different
//! bytes) as an INTERNALLY consistent input (its own sub-trace + cross-lock pass),
//! and check the LIVE-WIRE binding to the b1 seed message words REJECTS it (wrong
//! lanes != M0.. at the b1 seed row) while the length tie still holds. Returns true
//! iff rejected. `wrong_seed` must differ from `wallet_seed` and match its length.
bool CseedWrongSeedRejected_TESTONLY(std::span<const unsigned char> wallet_seed,
                                     std::span<const unsigned char> binding32,
                                     uint32_t index,
                                     std::span<const unsigned char> wrong_seed);

//! TEST-ONLY ZERO-PAD != SHA-PAD catch: proves that copying b1's 0x80 sha-pad byte
//! into a seed lane DIVERGES from ComputeCseed. (a) TV1 (16B): the correct 4-lane
//! input hashes to bf9f6543.., and a 5th lane sourced from b1's 0x80 pad word makes
//! it differ. (b) a non-word-aligned seed: the correct final PARTIAL lane zero-pads
//! its low bytes (high byte == the seed's last byte) and matches ComputeCseed, while
//! a 0x80-contaminated final lane does not. Returns true iff BOTH leaks are caught.
bool CseedPadLeakCaught_TESTONLY();

// ============================================================================
// The seg-2H WITNESSED-PARENT HARDENED CKD/HMAC AIR (native-green pass;
// no STARK round-trip). The HARDENED analog of seg-2: a STANDALONE
// 4-block (512-row) CKD HMAC proving ONE witnessed-parent HARDENED BIP32 step
// m/i' from a parent (k_par, c_par) with NO seed / master in scope. This is the
// MIDDLE-STEP circuit the chain verifier needs to chain the deeper hardened steps of a real path
// (e.g. m/84' -> m/84'/0' -> m/84'/0'/0'), where each hardened child is derived
// from a WITNESSED PARENT PRIVATE KEY, not the seed-anchored master (the hardened master circuit) and not
// the non-hardened witnessed parent (seg-2).
//
//   I'    = HMAC-SHA512(c_par, 0x00 || k_par || ser32(index))   (index >= 2^31)
//   I_L'  = I'[0..31], I_R' = I'[32..63]   (I_R' = child chain code, PUBLIC)
//   k_i   = (parse256(I_L') + k_par) mod n (child priv, PUBLIC)
//   reject: I_L' >= n  OR  k_i == 0        (invalid-child rule)
//
// Block roles map onto the hardened master circuit's CKD half b4..b7 (s0 inner ipad(c_par), s1 HARDENED
// data(0x00||k_par||index), s2 outer opad(c_par), s3 outer digest -> I'). IDENTICAL
// to seg-2 EXCEPT the s1 data block: its words 0..4 are PRIVATE and bound to the
// KPAR register + the hardened index by the hardened master circuit's BYTE-SHIFT gadget H5 (selBShift on s1
// round 4 == row 132) — the ONE structural difference from seg-2 (whose data block
// is the fully-public serP(P)||index). k_par/c_par are direct held-register
// witnesses (anchored at row 0), so there is NO seed / master node.
//
// MAXIMAL REUSE (additive discipline): BuildSeg2Trace / BuildSeg2Boundary /
// BuildSeg2Controls / CheckSeg2Trace / EmitConstraints + the hardened master circuit's b4..b7 HMAC blocks,
// the byte-shift gadget and the add-with-reduce mod-n are reused BYTE-FOR-BYTE,
// selector-driven. The hardened additions are ONLY: (a) the hardened data-block
// plan (s1 words 0..4 private, hardened index), (b) firing selBShift on row 132
// (PATCHED onto the reused controls — CT_INDEXVAL is already Fp(index)), (c) the
// LO8/LO8CR byte-shift witnesses on row 132 (OVERLAID onto the reused trace, which
// seg-2 leaves inert), and (d) BOTH-ENDS C_k (parent over COL_KPAR, child over
// COL_C2_KI) input-bound to the live registers at row 464 (the chain-verifier pattern) via the
// EXISTING Poseidon gadget — so a4d can chain this step's child_C_k to the
// next step's parent_C_k.
//
// BINDINGS (soundness): (1) the PARENT C_k is input-bound to the WITNESSED k_par
// register so a DECOUPLED parent (k_par not matching parent_C_k) rejects; (2) the
// CHILD C_k is on the k_i OUTPUT so the chain link is meaningful; (3) the byte-shift
// ties the s1 message to k_par + the journaled index so a wrong index or a tampered
// k_par register reject in-circuit. Blinding of the new secret lanes (the CKD
// SHA lanes, KPAR/CPAR, LO8/LO8CR, add-with-reduce/mod-n, and BOTH C_k Poseidon
// sub-traces) is DEFERRED to the STARK-prove pass, exactly as for the segment AIRs; the
// journal fields (index, k_i, I_R', C_k_parent, C_k_child) stay PUBLIC. This native
// pass reaches CheckTrace-green + the bindings + the negatives only.

//! Result of the seg-2H witnessed-parent HARDENED CKD check. Native-green == every
//! bool true, with ck_parent == ComputeCk(k_par) and ck_child == ComputeCk(k_i).
struct Seg2hNativeResult {
    bool built{false};            //!< hardened plan/witness/trace built, fail-closed cross-checks held
    bool sha_check_passed{false}; //!< seg-2H CheckTrace: EVERY selector*residual == 0 + boundary pins
    bool hard_msg_bound{false};   //!< s1 message words == 0x00||k_par||ser32(index) || SHA pad (byte-shift)
    // --- PARENT end: C_k over the witnessed k_par register COL_KPAR ---
    bool p_rounds_ok{false};      //!< in-circuit Poseidon C_k_parent rounds all hold (existing gadget)
    bool p_input_bound{false};    //!< C_k_parent row-0 rate lanes == pack8_BE(COL_KPAR @ row 464)
    bool p_output_bound{false};   //!< C_k_parent output == journal C_k_parent (Poseidon OUTPUT)
    bool p_matches_ref{false};    //!< journal C_k_parent == ComputeCk(k_par) == AuthorityCommitment
    // --- CHILD end: C_k over the child OUTPUT register COL_C2_KI (k_i) ---
    bool c_rounds_ok{false};      //!< in-circuit Poseidon C_k_child rounds all hold (existing gadget)
    bool c_input_bound{false};    //!< C_k_child row-0 rate lanes == COL_C2_KI @ row 464
    bool c_output_bound{false};   //!< C_k_child output == journal C_k_child (Poseidon OUTPUT)
    bool c_matches_ref{false};    //!< journal C_k_child == ComputeCk(k_i) (the seg-1/seg-2 chain link)
    bool child_derived{false};    //!< HMAC oracle + invalid-child rule held (fail-closed in the witness)
    std::array<unsigned char, 32> child_priv{};  //!< k_i (journal)
    std::array<unsigned char, 32> child_chain{}; //!< I_R' (journal)
    std::array<unsigned char, 32> ck_parent{};   //!< C_k_parent (chains BACK to the previous step)
    std::array<unsigned char, 32> ck_child{};    //!< C_k_child (chains FORWARD to the next step)
    std::array<unsigned char, 32> k_par{};       //!< echo of the witnessed parent key
    uint32_t rows{0};
    uint32_t columns{0};
};

//! TEST-ONLY FAST DEBUG LOOP (native, no STARK): build the seg-2H witnessed-parent
//! HARDENED CKD/HMAC AIR for parent (k_par, c_par) at hardened `index` (>= 2^31),
//! run the native CheckTrace + the byte-shift message binding + the BOTH-ENDS
//! existing C_k gadget (parent over COL_KPAR, child over COL_C2_KI), each live-wire
//! input-bound at the child row (464). Native-green == every bool true, ck_parent ==
//! ComputeCk(k_par), ck_child == ComputeCk(k_i). The child (k_i, I_R') is RETURNED
//! for the caller's DeriveBip32Path fixture lock (this path is witnessed-parent — no
//! seed in scope; the independent libsecp ground truth is the caller's seed-derived
//! fixture). ADDITIVE: no existing seg-2 / the hardened master circuit / the add-with-reduce column/constraint/boundary/
//! test is touched; the secret C_k sub-traces defer blinding. Fail-closed.
Seg2hNativeResult SelfCheckSeg2hHardened_TESTONLY(std::span<const unsigned char> k_par32,
                                                  std::span<const unsigned char> c_par32,
                                                  uint32_t index);

//! TEST-ONLY malleability negative: build a VALID seg-2H trace, add `delta` to the
//! committed cell (row, col), and rerun the seg-2H CheckTrace. Returns true iff it
//! REJECTS (the required result) — so a tampered k_i output, a decoupled k_par
//! register (the byte-shift / register-hold breaks), or a mutated SHA/byte-shift
//! cell is verifier-caught. Fail-closed.
bool Seg2hCellMutateRejected_TESTONLY(std::span<const unsigned char> k_par32,
                                      std::span<const unsigned char> c_par32,
                                      uint32_t index, uint32_t row, uint32_t col, uint64_t delta);

//! TEST-ONLY wrong-index negative: build the honest witness/trace/boundary for
//! `real_index` but the controls (CT_INDEXVAL) for `claimed_index`. The hardened master circuit's byte-shift
//! M4 constraint ties the s1 message word to CT_INDEXVAL, so real != claimed makes
//! selBShift's residual nonzero. Returns true iff the honest controls ACCEPT and the
//! claimed-index controls REJECT. Both indices must be hardened and differ.
bool Seg2hWrongIndexRejected_TESTONLY(std::span<const unsigned char> k_par32,
                                      std::span<const unsigned char> c_par32,
                                      uint32_t real_index, uint32_t claimed_index);

//! TEST-ONLY decoupled-parent negative: run the existing
//! C_k gadget over `wrong_parent32` as an INTERNALLY consistent input (commit ==
//! bind, so its OWN input_bound is TRUE — the "free/auxiliary parallel input"), and
//! check the LIVE-WIRE binding to the COL_KPAR derivation register REJECTS it.
//! Returns true iff rejected — a parent C_k cannot commit a scalar decoupled from the
//! actually-witnessed parent key. `wrong_parent32` must differ from k_par.
bool Seg2hDecoupledParentRejected_TESTONLY(std::span<const unsigned char> k_par32,
                                           std::span<const unsigned char> c_par32,
                                           uint32_t index,
                                           std::span<const unsigned char> wrong_parent32);

//! TEST-ONLY landmarks of the 4-block seg-2H trace (for the malleability tests).
struct Seg2hLayout {
    uint32_t rows;        //!< 512
    uint32_t columns;     //!< CKD_NUM_COLUMNS (1441)
    uint32_t row_child;   //!< s3 gap: add-with-reduce + mod-n over k_i (464)
    uint32_t col_ki;      //!< COL_C2_KI: the journal child-key limbs
    uint32_t row_bshift;  //!< s1 round 4: the byte-shift gadget row (132)
    uint32_t col_lo8;     //!< COL_LO8: the byte-shift low-byte witnesses
    uint32_t col_kpar;    //!< COL_KPAR: the witnessed parent-key register
};
Seg2hLayout Seg2hLayout_TESTONLY();

// ============================================================================
// The seg-2 NON-HARDENED BOTH-ENDS C_k variant. A mid-chain non-hardened
// CKD step (seg-2) on its own journals only its PARENT C_k in-circuit; its CHILD
// C_k is a VERIFIER-SIDE recompute ComputeCk(child_priv) (a4d BuildNonHardenedStep).
// At the STARK-prove pass child_priv is masked, so the verifier cannot
// recompute — the child C_k MUST become an IN-CIRCUIT journal. This variant is the
// NON-HARDENED analog of seg-2H's both-ends journal: it reuses the EXISTING seg-2
// trace VERBATIM (BuildSeg2Full — the fully-public serP(P)||index data block, NOT the
// hardened byte-shift) and ADDITIONALLY runs the EXISTING Poseidon C_k gadget
// (eccomplete::CkGadgetOverScalar) over the CHILD-key output register COL_C2_KI —
// exactly as seg-2H does its child end (SelfCheckSeg2hHardened_TESTONLY block (d)),
// input-bound to the LIVE add-with-reduce output at S2_ROW_CHILD via Seg2hKiCkInputBound.
//
// CONSTRAINT (i) — child_C_k = ComputeCk(k_i) via the existing gadget IN-CIRCUIT (not a
// free witness, not a native recompute): c_rounds_ok (gadget Poseidon rounds hold),
// c_input_bound (row-0 rate lanes == pack8_BE(COL_C2_KI @ ROW_CHILD) — the SAME wire the
// mod-n add-with-reduce OUTPUT), c_output_bound (gadget output == journal ck_child),
// c_matches_ref (journal ck_child == ComputeCk(k_i)). The parent end is UNCHANGED from
// seg-2 (input-bound to COL_KPAR). A decoupled child C_k (a scalar != the bound k_i
// register) fails c_input_bound; a tampered journal ck_child fails c_matches_ref.
//
// ADDITIVE: this is a NEW self-check; SelfCheckSeg2NonHardened_TESTONLY (the parent-only
// recompute path) and every existing seg-2 / seg-2H body stay BYTE-IDENTICAL. The
// blinding of the NEW secret lanes (the child C_k Poseidon STATE+SBOX sub-trace over the
// SECRET k_i) is DEFERRED to the STARK-prove pass (the parent C_k sub-trace + the CKD/mod-n lanes are the
// same secret lanes seg-2 already defers). The journal fields (serP, index, k_i, I_R',
// C_k_parent, C_k_child) stay PUBLIC. This native pass reaches CheckTrace-green + BOTH
// ends' bindings + the negatives only.

//! Result of the seg-2 NON-HARDENED BOTH-ENDS C_k check. Native-green == every
//! bool true, ck_parent == ComputeCk(k_par) AND ck_child == ComputeCk(k_i) (the
//! IN-CIRCUIT mid-chain handoff value the a4d boundary consumes).
struct Seg2BothEndsResult {
    bool built{false};            //!< seg-2 plan/witness/trace built, fail-closed cross-checks held
    bool sha_check_passed{false}; //!< seg-2 CheckTrace: EVERY selector*residual == 0 + boundary pins
    bool serp_msg_bound{false};   //!< b1 data-block message words == serP(P) || ser32(index) || SHA pad
    // --- PARENT end (UNCHANGED from seg-2): C_k over the k_par register COL_KPAR ---
    bool p_rounds_ok{false};      //!< in-circuit Poseidon C_k_parent rounds all hold (existing gadget)
    bool p_input_bound{false};    //!< C_k_parent row-0 rate lanes == pack8_BE(COL_KPAR @ S2_ROW_CHILD)
    bool p_output_bound{false};   //!< C_k_parent output == journal C_k_parent (Poseidon OUTPUT)
    bool p_matches_ref{false};    //!< journal C_k_parent == ComputeCk(k_par) == AuthorityCommitment
    // --- CHILD end: C_k over the child OUTPUT register COL_C2_KI (k_i) ---
    bool c_rounds_ok{false};      //!< in-circuit Poseidon C_k_child rounds all hold (existing gadget)
    bool c_input_bound{false};    //!< C_k_child row-0 rate lanes == COL_C2_KI @ S2_ROW_CHILD (LIVE WIRE)
    bool c_output_bound{false};   //!< C_k_child output == journal C_k_child (Poseidon OUTPUT)
    bool c_matches_ref{false};    //!< journal C_k_child == ComputeCk(k_i) (the mid-chain handoff)
    bool child_locked{false};     //!< k_i/I_R' == NonHardenedChild(k_par,c_par,index) (ground-truth oracle)
    std::array<unsigned char, 32> child_priv{};  //!< k_i (journal)
    std::array<unsigned char, 32> child_chain{}; //!< I_R' (journal)
    std::array<unsigned char, 32> ck_parent{};   //!< C_k_parent (chains BACK)
    std::array<unsigned char, 32> ck_child{};    //!< C_k_child (chains FORWARD — the IN-CIRCUIT handoff)
    std::array<unsigned char, 33> serp{};        //!< serP(P) (journal, PUBLIC message input)
    uint32_t rows{0};
    uint32_t columns{0};
};

//! TEST-ONLY FAST DEBUG LOOP (native, no STARK): build the seg-2 non-hardened CKD/HMAC
//! AIR for parent (k_par, c_par) at non-hardened `index` (< 2^31) via the EXISTING
//! seg-2 path (BuildSeg2Full, byte-for-byte UNCHANGED), then run the EXISTING
//! Poseidon C_k gadget at BOTH ends — parent over COL_KPAR, CHILD over COL_C2_KI —
//! each live-wire input-bound at the child row (S2_ROW_CHILD, 464), the NON-HARDENED
//! analog of seg-2H. Native-green == every bool true, ck_parent == ComputeCk(k_par),
//! ck_child == ComputeCk(k_i). ADDITIVE: no existing seg-2 / seg-2H column/constraint/
//! boundary/test is touched; the child C_k secret sub-trace defers blinding to the STARK-prove pass. Fail-closed.
Seg2BothEndsResult SelfCheckSeg2BothEnds_TESTONLY(std::span<const unsigned char> k_par32,
                                                  std::span<const unsigned char> c_par32,
                                                  uint32_t index);

//! TEST-ONLY DECOUPLED-CHILD negative (CHILD end): build the
//! seg-2 trace, then run the existing C_k gadget over `wrong_child32` as an INTERNALLY
//! consistent input (commit == bind, so the gadget's OWN input_bound is TRUE — the
//! "free/auxiliary parallel input"), and check the LIVE-WIRE binding to the COL_C2_KI
//! child-output register REJECTS it (pack8_BE(wrong) != COL_C2_KI @ S2_ROW_CHILD).
//! Returns true iff rejected — a child C_k cannot commit a scalar decoupled from the
//! actually-derived k_i. This ISOLATES constraint (i): the honest trace + parent end
//! stay green; ONLY the child input-binding fails. `wrong_child32` must differ from k_i.
bool Seg2DecoupledChildRejected_TESTONLY(std::span<const unsigned char> k_par32,
                                         std::span<const unsigned char> c_par32,
                                         uint32_t index,
                                         std::span<const unsigned char> wrong_child32);

// ============================================================================
// The MONOLITHIC 2-STEP COMPOSITE (native-green pass; no STARK round-
// trip). Proves the load-bearing MONOLITHIC linkage pattern: fold TWO ADJACENT
// DeeperHardened (seg-2H) chain steps into ONE composite and enforce the inter-
// step C_k boundary as an IN-CIRCUIT REGISTER-EQUALITY instead of the SEGMENT
// public-journal byte compare.
//
//   step1  m/84'    -> m/84'/0'      DeeperHardened (seg-2H)   child == k_i(step1)
//   step2  m/84'/0' -> m/84'/0'/0'   DeeperHardened (seg-2H)   parent == k_par(step2)
//
// THE BOUNDARY (PUBLIC in the SEGMENT form, IN-CIRCUIT here): the SEGMENT chain
// verifier (a4d VerifyChain [2]) links steps by a PUBLIC byte compare of the C_k
// JOURNAL fields — steps[i].ck_child == steps[i+1].ck_parent. MONOLITHIC replaces
// it with a register-equality on the ACTUAL derivation wires:
//   step1's CHILD C_k register  COL_C2_KI  @ S2_ROW_CHILD  (the derived child k_i)
//        ==
//   step2's PARENT C_k register COL_KPAR   @ S2_ROW_CHILD  (the witnessed parent),
// lane-by-lane (8 x 32-bit MSB-first). Because step1's child C_k gadget is live-wire
// bound to COL_C2_KI (Seg2hKiCkInputBound) and step2's parent C_k gadget is live-wire
// bound to COL_KPAR (Seg2CkInputBound), forcing COL_C2_KI(step1) == COL_KPAR(step2)
// forces ck_child(step1) == ck_parent(step2) WITHOUT ever journaling either C_k.
//
// PURE COMPOSITION (NO existing-AIR edit): BOTH
// boundary registers are ALREADY exposed and live-wire-bound by the EXISTING both-
// ends C_k bindings (seg-2H block (c)/(d): parent over COL_KPAR via Seg2CkInputBound,
// child over COL_C2_KI via Seg2hKiCkInputBound). The linkage is therefore a
// COMPOSITION-LAYER equality between two ALREADY-EXPOSED registers; it adds ZERO
// constraints to ckd_air's / ec_complete_air's constraint system. BuildSeg2hFull,
// CheckSeg2Trace, EmitConstraints, BuildSeg2Boundary and every existing test are
// BYTE-IDENTICAL and untouched.
//
// POSTURE: the boundary C_k values (ck_boundary_child/parent == ComputeCk of the
// shared key) are journaled MEASUREMENT-ONLY — they are NOT the enforcer. The enforcer
// is boundary_reg_equal (the trace-register equality); under trace blinding it compares SECRET
// committed lanes. Blinding of the new secret lanes is DEFERRED to the STARK-
// prove pass exactly as seg-2H (the CKD/mod-n lanes, KPAR/CPAR, and both C_k Poseidon
// sub-traces of BOTH steps). This native pass reaches CheckTrace-green (both sub-traces)
// + both live-wire bindings + the in-circuit boundary register-equality + the splice
// negative only.

//! Result of the MONOLITHIC 2-step composite. Native-green (composite_ok) ==
//! both sub-traces valid AND both boundary registers live-wire bound AND the in-circuit
//! boundary register-equality holds.
struct Monolithic2StepResult {
    bool built{false};              //!< both seg-2H sub-traces built (fail-closed)
    // --- step1 (the CHILD end of the boundary): its OWN seg-2H validity ---
    bool s1_trace_ok{false};        //!< step1 CheckSeg2Trace (hardened CKD + add-with-reduce + mod-n)
    bool s1_child_bound{false};     //!< step1 child C_k live-wire bound to COL_C2_KI (Seg2hKiCkInputBound)
    // --- step2 (the PARENT end of the boundary): its OWN seg-2H validity ---
    bool s2_trace_ok{false};        //!< step2 CheckSeg2Trace
    bool s2_parent_bound{false};    //!< step2 parent C_k live-wire bound to COL_KPAR (Seg2CkInputBound)
    // --- THE MONOLITHIC BOUNDARY (in-circuit register-equality, LOAD-BEARING) ---
    bool boundary_reg_equal{false}; //!< step1.COL_C2_KI == step2.COL_KPAR @ S2_ROW_CHILD, all 8 lanes
    bool composite_ok{false};       //!< AND of the five above — the composite native-green verdict
    // --- MEASUREMENT-ONLY journal: the C_k values, NOT the enforcer ---
    std::array<unsigned char, 32> ck_boundary_child{};  //!< ComputeCk(step1 child k_i)   [measurement-only]
    std::array<unsigned char, 32> ck_boundary_parent{}; //!< ComputeCk(step2 parent k_par)[measurement-only]
    std::array<unsigned char, 32> boundary_key{};       //!< the shared key (step1 child == step2 parent, honest)
    uint32_t rows{0};
    uint32_t columns{0};
};

//! TEST-ONLY FAST DEBUG LOOP (native, no STARK) — the MONOLITHIC 2-step
//! composite. Builds step1 (parent k_par1/c_par1 at hardened index1) and step2 (parent
//! k_par2/c_par2 at hardened index2) via the EXISTING BuildSeg2hFull path (byte-for-byte
//! UNCHANGED), runs each sub-trace's native CheckTrace, binds step1's child C_k to
//! COL_C2_KI and step2's parent C_k to COL_KPAR (reusing the existing gadget + the
//! existing live-wire helpers), then enforces the IN-CIRCUIT boundary register-equality
//! step1.COL_C2_KI == step2.COL_KPAR. Native-green (composite_ok) requires ALL of it.
//! In the honest chain step2's parent IS step1's child (m/84'/0'/0' derived from
//! m/84'/0'), so the boundary holds. Both indices must be hardened (>= 2^31). Fail-closed.
Monolithic2StepResult SelfCheckMonolithic2StepHardened_TESTONLY(
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2);

//! TEST-ONLY LINKAGE-SPLICE negative (SOUNDNESS-CRITICAL; the monolithic analog of
//! Seg2DecoupledChildRejected / CseedWrongSeedRejected): confirm the honest composite
//! is native-green, then REBUILD step2 from a DECOUPLED parent (wrong_par2/wrong_chain2,
//! a real self-consistent derivation — the "free/auxiliary parallel input" at the
//! composite level). The spliced step2's OWN seg-2H sub-trace stays valid AND its parent
//! C_k stays self-bound, but step1.COL_C2_KI (the honest child) != step2.COL_KPAR (the
//! decoupled parent), so the IN-CIRCUIT boundary register-equality REJECTS and the
//! composite is NOT green. Returns true iff: honest composite green, spliced sub-traces
//! individually valid, and ONLY the boundary (hence the whole composite) rejects. This
//! ISOLATES the register-equality — the POSITIVE alone cannot prove it is ENFORCED.
//! `wrong_par2_32`/`wrong_chain2_32` must be a valid parent pair != the honest step2 parent.
bool Monolithic2StepSpliceRejected_TESTONLY(
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2,
    std::span<const unsigned char> wrong_par2_32, std::span<const unsigned char> wrong_chain2_32);

// ============================================================================
// The MONOLITHIC 5-STEP COMPOSITE (native-green pass; no STARK round-
// trip). Folds the ENTIRE wallet path m/84'/0'/0'/0/0 into ONE composite and
// enforces ALL FOUR inter-step C_k boundaries as IN-CIRCUIT REGISTER-EQUALITIES
// (replacing the SEGMENT public-journal byte compares of a4d VerifyChain [2]),
// plus the step0 C_seed anti-splice IN-CIRCUIT. Extends the 2-step native composite (which proved
// the linkage PATTERN for one DeeperHardened->DeeperHardened boundary) across the
// THREE step-type transitions of the real path:
//
//   step0  m       -> m/84'          Hardened (the hardened master circuit, seed-anchored)  0x80000054
//   step1  m/84'   -> m/84'/0'       DeeperHardened (seg-2H)             0x80000000
//   step2  m/84'/0'-> m/84'/0'/0'    DeeperHardened (seg-2H)             0x80000000
//   step3  m/84'/0'/0'   -> .../0    NonHardened (seg-2 both-ends)         0
//   step4  m/84'/0'/0'/0 -> .../0/0  NonHardened (seg-2 both-ends)         0
//
// THE FOUR BOUNDARIES (each an IN-CIRCUIT register-equality, LOAD-BEARING):
//   b0  step0.COL_C2_KI @ ROW_CHILD(976)    == step1.COL_KPAR @ S2_ROW_CHILD(464)
//   b1  step1.COL_C2_KI @ S2_ROW_CHILD      == step2.COL_KPAR @ S2_ROW_CHILD   (the 2-step native composite)
//   b2  step2.COL_C2_KI @ S2_ROW_CHILD      == step3.COL_KPAR @ S2_ROW_CHILD
//   b3  step3.COL_C2_KI @ S2_ROW_CHILD      == step4.COL_KPAR @ S2_ROW_CHILD
// The SAME word/HB high-low lane mapping the 2-step native composite's MonoBoundaryRegEqual uses
// (child lane 2w == KPAR(w,1) high, child lane 2w+1 == KPAR(w,0) low); b0 is the
// only cross-ROW boundary (the hardened master circuit exposes its ends at ROW_CHILD, seg-2/
// seg-2H at S2_ROW_CHILD).
//
// PURE COMPOSITION (VERIFIED per-boundary — NO existing-AIR edit): EVERY boundary
// register is ALREADY exposed and live-wire-bound by an EXISTING both-ends C_k
// binding — the hardened master circuit (HardenedKparCkInputBound / HardenedKiCkInputBound),
// seg-2H and seg-2 (Seg2CkInputBound / Seg2hKiCkInputBound). The C_seed anti-
// splice reuses the EXISTING CseedInputBound live-wire (b1 seed words @ CS_SEED_ROW).
// The composite adds ZERO constraints to ckd_air / ec_complete_air / cseed_air.
//
// LEAF-HANDOFF (step4 -> leaf-binding): the fifth boundary, now an IN-CIRCUIT
// REGISTER-EQUALITY like the other four — enforced ONE LAYER UP (the end-to-end
// composite VerifyQd4MonolithicEndToEnd_TESTONLY in qd4_verifier), because the leaf's
// k*G leaf-key register lives in a SEPARATE circuit (leaf_binding / ec_complete_air).
// The API-surface that made this possible (ADDITIVE, ZERO new constraint in any existing
// AIR): the leaf C_k gadget's pack8_BE rate lanes are SURFACED — LeafBindingResult now
// carries `leaf_input_lanes` (the EXISTING ScalarCkGadget's own input_lanes, ==
// pack8_BE(leaf key), already input-bound to the k*G ladder's KG_COL_SBL_final by
// ck_input_bound), and THIS composite surfaces step4's child key register lanes as
// `step4_child_input_lanes` (== pack8_BE(COL_C2_KI @ S2_ROW_CHILD), tied to that live
// register by s4_child_bound). The end-to-end composite enforces the STRAIGHT 8-lane
// equality leaf_input_lanes == step4_child_input_lanes — REPLACING the C_k VALUE leaf-tie
// (a4d chain.leaf_ck == leaf.c_k) with a collision-immune register-equality, consistent
// with the four chain boundaries. This composite still journals the leaf C_k (== 58ffae3f..,
// ComputeCk of the 8d98d2f7.. leaf) MEASUREMENT-ONLY; leaf_handoff_in_circuit stays false
// HERE (the leaf circuit is not in scope at this layer — the end-to-end sets it).
//
// POSTURE: the C_k / C_seed / leaf values are journaled MEASUREMENT-ONLY (the
// enforcers are the register-equalities + live-wire bindings). Blinding of the
// new secret lanes is DEFERRED to the STARK-prove pass exactly as the 2-step native composite.

//! Result of the MONOLITHIC 5-step composite. Native-green (composite_ok) ==
//! all five sub-traces valid AND every participating C_k end live-wire bound AND the
//! step0 C_seed anti-splice bound AND all FOUR in-circuit boundary register-equalities.
struct Monolithic5StepResult {
    bool built{false};              //!< all five sub-traces built (fail-closed)
    // --- per-step OWN validity (native trace-check) ---
    bool s0_trace_ok{false};        //!< step0 the hardened master circuit CheckTrace (SHA + master + CKD + mod-n)
    bool s1_trace_ok{false};        //!< step1 seg-2H CheckSeg2Trace
    bool s2_trace_ok{false};        //!< step2 seg-2H CheckSeg2Trace
    bool s3_trace_ok{false};        //!< step3 seg-2 CheckSeg2Trace
    bool s4_trace_ok{false};        //!< step4 seg-2 CheckSeg2Trace
    // --- per-end C_k live-wire bindings (the registers the boundaries read) ---
    bool s0_parent_bound{false};    //!< step0 parent C_k -> COL_KPAR @ ROW_CHILD (seed-side anchor)
    bool s0_child_bound{false};     //!< step0 child  C_k -> COL_C2_KI @ ROW_CHILD (b0 child end)
    bool s1_parent_bound{false};    //!< step1 parent C_k -> COL_KPAR @ S2_ROW_CHILD (b0 parent end)
    bool s1_child_bound{false};     //!< step1 child  C_k -> COL_C2_KI @ S2_ROW_CHILD (b1 child end)
    bool s2_parent_bound{false};    //!< step2 parent C_k -> COL_KPAR (b1 parent end)
    bool s2_child_bound{false};     //!< step2 child  C_k -> COL_C2_KI (b2 child end)
    bool s3_parent_bound{false};    //!< step3 parent C_k -> COL_KPAR (b2 parent end)
    bool s3_child_bound{false};     //!< step3 child  C_k -> COL_C2_KI (b3 child end)
    bool s4_parent_bound{false};    //!< step4 parent C_k -> COL_KPAR (b3 parent end)
    bool s4_child_bound{false};     //!< step4 child  C_k -> COL_C2_KI (leaf end; leaf-tie value)
    // --- C_seed anti-splice (step0 seed-anchored master, in-circuit live-wire) ---
    bool cseed_ok{false};           //!< rounds + CseedInputBound(b1 seed words) + length_tie + output
    // --- THE FOUR MONOLITHIC BOUNDARIES (in-circuit register-equality, LOAD-BEARING) ---
    bool boundary_b0{false};        //!< step0.COL_C2_KI == step1.COL_KPAR
    bool boundary_b1{false};        //!< step1.COL_C2_KI == step2.COL_KPAR (the 2-step native composite)
    bool boundary_b2{false};        //!< step2.COL_C2_KI == step3.COL_KPAR
    bool boundary_b3{false};        //!< step3.COL_C2_KI == step4.COL_KPAR
    bool composite_ok{false};       //!< AND of all of the above — the composite native-green verdict
    // --- MEASUREMENT-ONLY journals: the values, NOT the enforcers ---
    std::array<unsigned char, 32> seed_ck{};         //!< C_k(master) seed-side anchor
    std::array<unsigned char, 32> c_seed{};          //!< C_seed(wallet_seed) (step0) [== bf9f6543.. TV1]
    std::array<unsigned char, 32> leaf_ck{};         //!< C_k(leaf) endpoint [== 58ffae3f..]
    std::array<unsigned char, 32> leaf_priv{};       //!< leaf key m/84'/0'/0'/0/0 [== 8d98d2f7..]
    std::array<unsigned char, 32> boundary_key_b0{}; //!< b0 shared key priv(m/84')
    std::array<unsigned char, 32> boundary_key_b1{}; //!< b1 shared key priv(m/84'/0')
    std::array<unsigned char, 32> boundary_key_b2{}; //!< b2 shared key priv(m/84'/0'/0')
    std::array<unsigned char, 32> boundary_key_b3{}; //!< b3 shared key priv(m/84'/0'/0'/0)
    //! LEAF-HANDOFF SURFACE (ADDITIVE): step4's child key register lanes —
    //! pack8_BE(COL_C2_KI @ S2_ROW_CHILD), tied to that LIVE register by s4_child_bound
    //! (Seg2hKiCkInputBound). This is the chain endpoint the end-to-end leaf-handoff
    //! register-equality compares against the leaf-binding's leaf-key register (see
    //! qd4_verifier VerifyQd4MonolithicEndToEnd_TESTONLY). Meaningful only when composite_ok
    //! (which ANDs s4_child_bound); the leaf-handoff equality itself is ENFORCED in the
    //! end-to-end composite, not here.
    std::array<stark::Fp, 8> step4_child_input_lanes{};
    //! LEAF-HANDOFF register-equality verdict. Within the 5-step composite this stays
    //! false: the leaf-binding's k*G key register lives in a SEPARATE circuit (leaf_binding
    //! / ec_complete_air), so the equality is enforced ONE layer up — the end-to-end
    //! composite (VerifyQd4MonolithicEndToEnd_TESTONLY) sets ITS leaf_handoff_in_circuit
    //! true when step4_child_input_lanes == the leaf's surfaced leaf_input_lanes. NOT a
    //! failure here; the value simply is not decided at this layer.
    bool leaf_handoff_in_circuit{false};
    uint32_t seed_len{0};
    uint32_t rows_master{0};        //!< the hardened master circuit trace length (N)
    uint32_t rows_seg{0};           //!< seg-2 / seg-2H trace length (S2_N)
    uint32_t columns{0};
};

//! TEST-ONLY FAST DEBUG LOOP (native, no STARK) — the MONOLITHIC 5-step
//! composite for the wallet path m/84'/0'/0'/0/0. Builds step0 (the hardened master circuit seed-anchored
//! master from wallet_seed/binding32 at index0), step1/step2 (seg-2H DeeperHardened
//! from their witnessed parent at index1/index2), step3/step4 (seg-2 NonHardened at
//! index3/index4) via the EXISTING build paths (byte-for-byte UNCHANGED), runs each
//! sub-trace's native CheckTrace, binds every C_k end to its live register, binds the
//! step0 C_seed to the b1 seed words, then enforces the FOUR in-circuit boundary
//! register-equalities. Native-green (composite_ok) requires ALL of it. index0/1/2 must
//! be hardened (>= 2^31); index3/4 non-hardened (< 2^31). Fail-closed.
Monolithic5StepResult SelfCheckMonolithic5StepFull_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32, uint32_t index0,
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2,
    std::span<const unsigned char> k_par3_32, std::span<const unsigned char> c_par3_32, uint32_t index3,
    std::span<const unsigned char> k_par4_32, std::span<const unsigned char> c_par4_32, uint32_t index4);

//! TEST-ONLY PER-BOUNDARY LINKAGE-SPLICE negative (SOUNDNESS-CRITICAL; the 5-step native composite
//! analog of Monolithic2StepSpliceRejected). For boundary `which_boundary` (0..3),
//! confirm the honest 5-step composite is green, then rebuild ONLY that boundary's
//! PARENT-side step from a DECOUPLED parent (wrong_par_32/wrong_chain_32 — a real,
//! self-consistent derivation, the "free/auxiliary parallel input" at the composite
//! level), and check that the boundary register-equality REJECTS in ISOLATION: both
//! sub-traces stay individually valid AND both C_k ends stay live-wire bound, but the
//! decoupled parent register != the honest child register, so ONLY the boundary fails.
//! Returns true iff rejected in isolation. `wrong_par_32`/`wrong_chain_32` must be a
//! valid parent pair != the honest parent of the spliced step.
bool Monolithic5StepBoundarySpliceRejected_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32, uint32_t index0,
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2,
    std::span<const unsigned char> k_par3_32, std::span<const unsigned char> c_par3_32, uint32_t index3,
    std::span<const unsigned char> k_par4_32, std::span<const unsigned char> c_par4_32, uint32_t index4,
    uint32_t which_boundary,
    std::span<const unsigned char> wrong_par_32, std::span<const unsigned char> wrong_chain_32);

//! TEST-ONLY MINIMAL-DIFFERENCE SPLICE negative. For
//! boundary `which_boundary` (0..3), build the boundary's two honest sub-traces, confirm
//! the register-equality holds, then perturb it by a MINIMAL difference and require it to
//! REJECT: (a) a SINGLE-LANE +1 delta on one COL_KPAR limb of the parent; (b) a SINGLE-LANE
//! +1 delta on one COL_C2_KI limb of the child; (c) a HIGH-LOW-HALF swap of one COL_KPAR
//! word whose halves differ. This proves the cross-LAYOUT lane mapping (COL_C2_KI
//! sequential-MSB <-> COL_KPAR word/HB high-low) catches 1-lane differences and half-swaps,
//! not only wholly-different scalars — exactly where a cross-layout mapping bug would hide.
//! Returns true iff the honest boundary holds AND all three minimal perturbations reject.
bool Monolithic5StepMinimalDiffSpliceRejected_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32, uint32_t index0,
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2,
    std::span<const unsigned char> k_par3_32, std::span<const unsigned char> c_par3_32, uint32_t index3,
    std::span<const unsigned char> k_par4_32, std::span<const unsigned char> c_par4_32, uint32_t index4,
    uint32_t which_boundary);

//! Constraint-count statistics for the measurement report (pure function).
struct CkdAirStats {
    uint32_t num_columns;
    uint32_t transition_constraints; //!< all non-boundary constraint instances
    uint32_t boundary_constraints;   //!< for a word-aligned seed (mixed-word pins add 64-8*(L%8))
    uint32_t max_constraint_degree;
    uint32_t rows;
};
CkdAirStats GetCkdAirStats();

// ============================================================================
// The FIRST COMPOSITE STARK for the QD4 monolithic recovery proof (the
// 2-step composite). Turns the 2-step native composite's NATIVE
// monolithic composite (SelfCheckMonolithic2StepHardened + MonoBoundaryRegEqual)
// into a REAL STARK: the two DeeperHardened seg-2H segment traces (step1 m/84'->
// m/84'/0', step2 m/84'/0'->m/84'/0'/0') are FOLDED SIDE-BY-SIDE into ONE
// committed composite trace of 2 x CKD_NUM_COLUMNS columns x S2_N rows (step1 in
// the left band [0, CKD_NUM_COLUMNS), step2 in the right band [CKD_NUM_COLUMNS,
// 2*CKD_NUM_COLUMNS)), and the 2-step native composite boundary register-equality (step1.COL_C2_KI
// == step2.COL_KPAR @ S2_ROW_CHILD, 8 lanes) is expressed as an ACTUAL AIR BOUNDARY
// CONSTRAINT in the committed trace (a same-row PAIRED-COLUMN equality quotient,
// (T[col_a] - T[col_b]) / (x - g^S2_ROW_CHILD)), proven + verified with FRI.
//
// PURE COMPOSITION: the composite AIR REUSES
// EACH SEGMENT'S OWN EmitConstraints VERBATIM (one call over each band, each with
// an INDEPENDENT Fiat-Shamir coefficient block) and ADDS the boundary equality as
// a NEW COMPOSITION-LAYER constraint over the composite trace's already-exposed
// columns (COL_C2_KI of the left band, COL_KPAR of the right band). It edits NO
// segment AIR's constraint system (ckd_air / ec_complete_air EmitConstraints are
// byte-identical). The paired-column boundary is the STARK analog of the 2-step native composite's
// MonoBoundaryRegEqual — same word/HB high-low lane mapping.
//
// SPLICE NEGATIVE (STARK-LEVEL): a decoupled step2 (parent != step1's child) folds
// two individually-valid sub-traces whose boundary registers DIFFER, so the paired
// -column quotient does NOT vanish at g^S2_ROW_CHILD, its committed low-degree
// extension is not the true quotient polynomial, and the composite OOD constraint
// consistency check (and FRI) REJECT — a VERIFIER rejection on the committed trace,
// not a native pre-check. NO leaf/address here.

//! Result of the 2-step composite STARK prove (TEST-ONLY). `built` == the composite
//! proof was produced; `honest_self_check` == both sub-traces native-valid AND the
//! boundary register-equality held before proving (skipped for a splice build).
struct MonoComposite2StepStark {
    bool built{false};
    bool honest_self_check{false};   //!< both bands native-valid + MonoBoundaryRegEqual (false for a splice)
    uint32_t rows{0};                //!< S2_N (512), the composite trace length
    uint32_t columns{0};             //!< 2 * CKD_NUM_COLUMNS (the folded composite width W)
    uint64_t proof_bytes{0};         //!< serialized composite STARK proof length
    //! The shared boundary key (step1 child == step2 parent, honest) == priv(m/84'/0');
    //! byte-stable vs the 2-step native composite (the equality is between registers, not a new value).
    std::array<unsigned char, 32> boundary_key{};
    //! ComputeCk(boundary_key) — MEASUREMENT-ONLY (the enforcer is the STARK
    //! paired-column boundary constraint, not this C_k value). Byte-stable vs the 2-step native composite.
    std::array<unsigned char, 32> ck_boundary{};
    std::vector<unsigned char> proof; //!< serialized composite STARK proof (self-contained journal)
};

//! TEST-ONLY. PROVE the 2-step composite STARK. Builds step1 (k_par1/c_par1 at
//! hardened index1) and step2 (k_par2/c_par2 at hardened index2) via the EXISTING
//! BuildSeg2hFull path (byte-for-byte UNCHANGED), folds them side-by-side into ONE
//! committed composite trace, and proves it with the boundary register-equality as an
//! AIR paired-column boundary constraint (no blinding). Returns the serialized proof.
//! If `wrong_par2_32`/`wrong_chain2_32` are non-empty, step2 is REBUILT from that
//! DECOUPLED parent (a real self-consistent derivation) and the honest boundary
//! self-check is skipped, so the produced proof carries a VIOLATED composite boundary
//! and MUST fail MonoComposite2StepStarkVerify_TESTONLY. Both indices must be hardened.
//! Trace blinding: `blind` (LAST, defaulted true — the shipping path) gates the commit-
//! layer zero-knowledge trace mask r_c(x)*(x^COMP_N - 1) applied to EVERY committed
//! composite column after INTT / before LDE. `blinded_cols_out` (TEST-ONLY) records
//! the index of every column actually masked (for the |blind_set|==COMP_COLUMNS
//! structural-completeness check). Both default so all existing callers are unaffected.
MonoComposite2StepStark MonoComposite2StepStarkProve_TESTONLY(
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2,
    std::span<const unsigned char> binding32,
    std::span<const unsigned char> wrong_par2_32 = {},
    std::span<const unsigned char> wrong_chain2_32 = {},
    bool blind = true,
    std::vector<uint32_t>* blinded_cols_out = nullptr);

//! TEST-ONLY. VERIFY a serialized 2-step composite STARK proof at STARK-VERIFICATION
//! level: deserialize, replay the Fiat-Shamir transcript, recompute both segment
//! AIRs' OOD constraint composition (each band's EmitConstraints VERBATIM) PLUS the
//! composite paired-column boundary equality, check all Merkle paths, DEEP and FRI +
//! the non-vacuous final degree bound. Returns true iff the committed composite trace
//! satisfies BOTH segment AIRs AND the boundary register-equality constraint. A
//! spliced trace fails here (the boundary quotient does not vanish). Pure function of
//! the proof bytes + binding; fail-closed.
bool MonoComposite2StepStarkVerify_TESTONLY(std::span<const unsigned char> proof_bytes,
                                            std::span<const unsigned char> binding32);

//! TEST-ONLY (hiding harness). Replays the composite verifier's Fiat-Shamir
//! transcript for a serialized composite proof to recover the out-of-domain point
//! z (and z_g = z*g) and the CKD_NUM_QUERIES LDE query points, in query order, and
//! surfaces the column openings the proof already carries (the 2 OOD frames + the
//! per-query trace-value rows). A test pairs these with any column index to run the
//! degree-<COMP_N linear-algebra hiding checks (rank + per-lane k-recovery). Pure
//! function of the proof bytes + binding; fail-closed.
struct CompOodQueryPoints {
    stark::Fp z{};
    stark::Fp z_g{};
    std::vector<stark::Fp> query_x;                 //!< num_queries LDE points, query order
    std::vector<stark::Fp> ood0;                    //!< COMP_COLUMNS OOD trace evals at z
    std::vector<stark::Fp> ood1;                    //!< COMP_COLUMNS OOD trace evals at z_g
    std::vector<std::vector<stark::Fp>> query_vals; //!< [num_queries][COMP_COLUMNS] trace openings
};
bool CompOodQueryPoints_TESTONLY(std::span<const unsigned char> proof_bytes,
                                 std::span<const unsigned char> binding32, CompOodQueryPoints& out);

// ============================================================================
// The FULL 5-STEP DERIVATION-CHAIN COMPOSITE STARK (the fold + trace blinding;
// The FRI randomizer polynomial is described at the degree bound below).
// Generalizes the 2-step composite STARK's 2-band
// composite to ALL FIVE QD4 chain steps of the wallet path m/84'/0'/0'/0/0, folded
// SIDE-BY-SIDE into ONE committed composite trace at a COMMON length
// N_CHAIN = CKD_TRACE_LENGTH = 1024 (the hardened master circuit's native length) and width
// W_CHAIN = 5 * CKD_NUM_COLUMNS = 7205.
//
//   band0  step0  m       -> m/84'          the hardened master circuit (native 1024 rows)
//   band1  step1  m/84'   -> m/84'/0'       seg-2H DeeperHardened (512 -> pad 1024)
//   band2  step2  m/84'/0'-> m/84'/0'/0'    seg-2H DeeperHardened (512 -> pad 1024)
//   band3  step3  m/84'/0'/0'   -> .../0    seg-2 NonHardened     (512 -> pad 1024)
//   band4  step4  m/84'/0'/0'/0 -> .../0/0  seg-2 NonHardened     (512 -> pad 1024)
//
// THE PADDING FACT (established, not re-derived): zero-padding a 512-row seg band to
// 1024 rows (rows 512..1023 all-zero) breaks NO seg-2 constraint — every next-row
// constraint is selector-gated (selectors zero on padding), the only unconditional
// constraints are current-row booleanity/crumb checks that ZERO satisfies, and the
// seg's last real row 511 already has every next-row selector off. The held-constant
// COL_KPAR register is CONTINUED through each seg band's padding (rows 512..1023 hold
// k_par, not zero — this too breaks no constraint, since COL_KPAR has no unconditional
// constraint and its hold selector is off on those rows) so the cross-step boundary b0
// can read step1.COL_KPAR at the MASTER's child row 976.
//
// FOUR BOUNDARIES (each an 8-lane SAME-ROW paired-column equality, the 5-step native composite
// BoundaryRegEqualAtRows high/low-half lane remap: child lane 2w == parent KPAR(w,1),
// 2w+1 == KPAR(w,0)):
//   b0  band0.COL_C2_KI @976 == band1.COL_KPAR @976   (master child == step1 parent)
//   b1  band1.COL_C2_KI @464 == band2.COL_KPAR @464
//   b2  band2.COL_C2_KI @464 == band3.COL_KPAR @464
//   b3  band3.COL_C2_KI @464 == band4.COL_KPAR @464
// PURE COMPOSITION: each band reuses its OWN EmitConstraints VERBATIM (5 INDEPENDENT
// Fiat-Shamir coefficient blocks) and the 5-step native composite BuildMonoMasterStep / BuildSeg2hFull
// / BuildSeg2Full builders VERBATIM; the 4 boundaries are NEW composition-layer
// paired-column constraints over already-exposed columns. NO existing/seg AIR is edited.
//
// Trace blinding masks ALL 7205 committed columns with r_c(x)*(x^N_CHAIN - 1)
// (per-column PRF, degree CKD_BLIND_DEGREE), keyed on the full statement + all 5
// bands' committed secret material. deg(Q) = 3*1024 + 4*64 = 3328 < 8*1024. Working
// journal (all 5 bands' scalars public) — the {record,address}-strip and the
// C_seed-drop are not done here.
// ============================================================================

//! Chain-composite shape (exposed for the tests).
static constexpr uint32_t CKD_CHAIN_BANDS  = 5;
static constexpr uint32_t CKD_CHAIN_WIDTH  = CKD_CHAIN_BANDS * CKD_NUM_COLUMNS; //!< 7205 (W_CHAIN)
static constexpr uint32_t CKD_CHAIN_LENGTH = CKD_TRACE_LENGTH;                  //!< 1024 (N_CHAIN)
//! FRI randomizer polynomial degree bound (< MAX_CONSTRAINT_DEGREE * N_CHAIN = 8192).
//! A uniform random polynomial R(X) of degree < CKD_CHAIN_FRI_DEGREE_BOUND added as delta*R(X)
//! to the DEEP polynomial f_0(X) acts as a one-time pad over the entire 8192-dim FRI polynomial
//! space, giving PERFECT zero-knowledge (statistical distance 0 in the ROM) for all FRI layers,
//! final polynomial, and randomizer openings, while trace blinding (B=64 >= |S|-1 where |S|<=56)
//! gives PERFECT zero-knowledge for all trace, OOD, and nonlinear constraint query openings.
static constexpr uint32_t CKD_CHAIN_FRI_DEGREE_BOUND = stark::MAX_CONSTRAINT_DEGREE * CKD_CHAIN_LENGTH; //!< 8192

//! Result of the 5-step chain composite STARK prove (TEST-ONLY). `built` ==
//! the composite proof was produced; `honest_self_check` == all 5 bands native-valid
//! AND all 4 boundary register-equalities held before proving (skipped for a splice).
struct MonoComposite5StepChainStark {
    bool built{false};
    bool honest_self_check{false};
    uint32_t rows{0};                //!< N_CHAIN (1024), the composite trace length
    uint32_t columns{0};             //!< W_CHAIN (7205), the folded composite width
    uint64_t proof_bytes{0};         //!< serialized composite STARK proof length
    uint32_t constraint_poly_degree{0}; //!< measured exact degree of Q(X) on real trace (< 8192)
    //! MEASUREMENT-ONLY — the four shared boundary keys (byte-stable vs the 5-step native composite):
    //! priv(m/84'), priv(m/84'/0'), priv(m/84'/0'/0'), priv(m/84'/0'/0'/0), and the
    //! wallet leaf priv(m/84'/0'/0'/0/0). The enforcer is the STARK paired-column
    //! boundary constraint, not these values.
    std::array<unsigned char, 32> boundary_key_b0{};
    std::array<unsigned char, 32> boundary_key_b1{};
    std::array<unsigned char, 32> boundary_key_b2{};
    std::array<unsigned char, 32> boundary_key_b3{};
    std::array<unsigned char, 32> leaf_priv{};
    std::vector<unsigned char> proof; //!< serialized composite STARK proof (self-contained journal)
};

//! TEST-ONLY. PROVE the 5-step chain composite STARK. Builds band0 (the hardened master circuit
//! from `wallet_seed`/`binding32` at hardened `index0`) via BuildMonoMasterStep's path,
//! bands 1..4 (seg-2H hardened for index1/index2, seg-2 non-hardened for index3/index4)
//! via BuildSeg2hFull / BuildSeg2Full (byte-for-byte UNCHANGED), folds them side-by-side
//! at N_CHAIN=1024 (seg bands zero-padded, COL_KPAR held through padding), and proves it
//! with the FOUR boundary register-equalities as AIR paired-column boundary constraints.
//! Returns the serialized proof. index0/1/2 must be hardened (>= 2^31); index3/4
//! non-hardened (< 2^31).
//!
//! `splice_boundary` in [0,3] REBUILDS that boundary's PARENT-side step (band
//! splice_boundary+1) from the DECOUPLED (`wrong_par_32`, `wrong_chain_32`) — a real
//! self-consistent derivation — and skips the honest boundary self-check, so the proof
//! carries a VIOLATED composite boundary and MUST fail the verifier. -1 = honest.
//!
//! `blind` (defaulted true, the shipping path) gates the commit-layer trace mask
//! r_c(x)*(x^N_CHAIN - 1) applied to EVERY committed composite column after INTT /
//! before LDE. `blinded_cols_out` (TEST-ONLY) records the index of every masked column.
//!
//! `tamper_band`/`tamper_row`/`tamper_col`/`tamper_delta` (TEST-ONLY, defaulted inert):
//! if `tamper_band` >= 0, adds `tamper_delta` to the FOLDED composite cell (band,row,col)
//! AFTER the (unpadded) native self-check and folding but BEFORE commit — used by the
//! padding-tamper negative to show a booleanity-checked padding cell is rejected by the
//! verifier while a non-constrained padding cell is inert.
MonoComposite5StepChainStark MonoComposite5StepChainStarkProve_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32, uint32_t index0,
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2,
    std::span<const unsigned char> k_par3_32, std::span<const unsigned char> c_par3_32, uint32_t index3,
    std::span<const unsigned char> k_par4_32, std::span<const unsigned char> c_par4_32, uint32_t index4,
    int splice_boundary = -1,
    std::span<const unsigned char> wrong_par_32 = {},
    std::span<const unsigned char> wrong_chain_32 = {},
    bool blind = true,
    std::vector<uint32_t>* blinded_cols_out = nullptr,
    int tamper_band = -1, uint32_t tamper_row = 0, uint32_t tamper_col = 0, uint64_t tamper_delta = 0,
    bool tamper_rand_degree = false);

//! TEST-ONLY. VERIFY a serialized 5-step chain composite STARK proof: deserialize,
//! replay the Fiat-Shamir transcript, recompute ALL FIVE bands' OOD constraint composition
//! (each band's EmitConstraints VERBATIM) PLUS the four composite paired-column boundary
//! equalities, check all Merkle paths (including the FRI randomizer leaf), DEEP and FRI +
//! the non-vacuous final degree bound.
//! Returns true iff the committed composite trace satisfies all five band AIRs AND the four
//! boundary register-equalities AND the FRI randomizer satisfies the degree bound.
//! Pure function of the proof bytes + binding; fail-closed.
bool MonoComposite5StepChainStarkVerify_TESTONLY(std::span<const unsigned char> proof_bytes,
                                                 std::span<const unsigned char> binding32);

//! TEST-ONLY (perfect-ZK verification harness). Replays the chain verifier's
//! Fiat-Shamir transcript for a serialized chain composite proof and exposes EVERY public
//! opening point and value (OOD, trace queries, constraint queries, randomizer queries,
//! FRI layers, final polynomial) so tests can prove perfect hiding on real proof values.
struct CompChainOodQueryPoints {
    stark::Fp z{}, z_g{};
    stark::Fp gamma{};                                   //!< DEEP constraint-quotient coefficient
    stark::Fp delta{};                                   //!< DEEP FRI-randomizer coefficient
    std::vector<stark::Fp> alphas;                       //!< [num_columns] DEEP z-frame trace coefficients
    std::vector<stark::Fp> betas;                        //!< [num_columns] DEEP z_g-frame trace coefficients
    std::vector<stark::Fp> fri_alphas;                   //!< [fri_layers] FRI folding coefficients
    std::vector<uint64_t> query_indices;                 //!< [num_queries] LDE query indices
    uint64_t lde_size{0};                                //!< N_CHAIN * blowup (131072)
    stark::Fp coset_shift{};                             //!< LDE coset shift
    stark::Fp g_lde{};                                   //!< LDE-domain generator
    stark::Fp omega_trace{};                             //!< trace-domain generator (order N_CHAIN)
    uint32_t num_columns{0};                             //!< W_CHAIN (7205)
    uint32_t fri_layers{0};                              //!< 9
    uint32_t final_len{0};                               //!< 16
    std::vector<stark::Fp> ood0, ood1;                   //!< [num_columns] OOD trace evals at z, z_g
    stark::Fp ood_constraint{};                          //!< OOD constraint eval at z
    std::vector<stark::Fp> constraint_vals;              //!< [num_queries] constraint_lde[idx] openings
    std::vector<stark::Fp> rand_vals;                    //!< [num_queries] rand_lde[idx] openings
    std::vector<std::vector<stark::Fp>> fri_vals;        //!< [num_queries][fri_layers] fri value openings
    std::vector<std::vector<stark::Fp>> fri_sibs;        //!< [num_queries][fri_layers] fri sibling openings
    std::vector<stark::Fp> fri_final_coeffs;             //!< [final_len] FRI final-poly coefficients
};
bool CompChainOodQueryPoints_TESTONLY(std::span<const unsigned char> proof_bytes,
                                      std::span<const unsigned char> binding32, CompChainOodQueryPoints& out);

} // namespace QSAVE::seedproof::ckdair

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_CKD_AIR_H
