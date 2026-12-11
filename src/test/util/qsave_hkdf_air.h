// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE seed-derivation clause-1: the private-witness
// HKDF-SHA512 derivation AIR, composed with the commit_air commitment.
//
// This is the clause-1 discharge. It proves, inside ONE STK2 STARK:
//
//     qd4_root         = HKDF-Extract-SHA512("QD4/v1/root", wallet_seed)
//     authority_secret = HKDF-Expand-SHA512(qd4_root,
//                          "QD4/v1/authority-secret" || leaf_context, 32)
//     Cx               = COMMIT(authority_secret)        (Poseidon TraceHash)
//
// with `wallet_seed` a PRIVATE committed witness (never in the journal or any
// public column) and only (seed_len, leaf_context, Cx) public. A verifying
// proof therefore establishes that the public Cx is the commitment of the
// authority secret derived from a wallet seed the prover holds — Cx is proven
// SEED-derived, not merely "some secret opens Cx" (which is commit_air's
// weaker, commitment-only statement). The seed-level negative is enforceable:
// a proof whose committed seed does not derive the claimed Cx is rejected by
// the VERIFIER (OOD composition identity / FRI), not merely by the prover's
// own gate.
//
// Like sha_air, secp_air and commit_air this is a MEASUREMENT + LOCK gadget: no IQSAVEVerifier
// adapter, no auth modes, no profile entry, no activation path; stark/ and
// verify.cpp are untouched. Same Goldilocks/Poseidon FRI stack (blowup 128,
// 27 without-replacement queries, 16-bit grinding).
//
// =====================  WHAT IS PROVED (honest scope)  ======================
//
// The full QD4 authority-secret derivation is 4 HMAC-SHA512 evaluations
// spanning 8 SHA-512 compressions, laid out as 8 consecutive 128-row blocks
// (1024 rows) in ONE trace, plus the Poseidon commitment embedded in the final
// block's inert cross-section gap:
//
//   b0  extract-inner ipad block   M = ("QD4/v1/root"||0..) ^ 0x36..   PUBLIC
//   b1  extract-inner seed block   M = wallet_seed || sha-pad          PRIVATE
//   b2  extract-outer opad block   M = key ^ 0x5c..                   PUBLIC
//   b3  extract-outer digest blk   M = inner_digest || pad      words 0-7 PRIV
//   b4  expand-inner ipad block    M = PRK^0x36 || 0x36^64      words 0-7 PRIV
//   b5  expand-inner info block    M = info||0x01||pad                 PUBLIC
//   b6  expand-outer opad block    M = PRK^0x5c || 0x5c^64      words 0-7 PRIV
//   b7  expand-outer digest blk    M = T1_inner || pad          words 0-7 PRIV
//        + gap rows 80..114: the 8x32-bit injective packing of Hout words 0..3
//          (each word -> its hi32,lo32 halves = two rate limbs) into the 8-lane
//          bus, then the 30-round standard Poseidon sponge (length-domain-sep
//          state[11]+=8); boundary pins the output to fp4(Cx).
//
// Unlike sha_air (public message), the verifier can NOT recompute the message
// schedule or the block chaining. Both are enforced in-circuit:
//
//  * PRIVATE SLIDING-WINDOW SCHEDULE. A 17-entry committed shift register
//    WIN[0..16] carries the message-word window: WIN[j] at round row t holds
//    W[t-j]. WIN shifts under sha_air's selNotLast; sha_air's sigma recurrence is
//    re-bound from public control columns onto WIN[0]/WIN[7]/WIN[16] and the
//    committed wm2/wm15 bit banks onto WIN[2]/WIN[15]. Public message words
//    (paddings, lengths, key blocks, the public info block) pin WIN[0] against
//    a verifier-recomputed control column; private words are free committed
//    witness (the seed) or bus-fed (digests, PRK^pads).
//
//  * COMMITTED HIN/HOUT CHAINING. HBUS (8 words) copies each block's entering
//    state at row 0 and holds it to the last round, where the Davies-Meyer
//    feed-forward HOUT = HBUS + OS(last round) is computed with committed
//    boolean carries. HOUT is held/shifted across the inert gap rows
//    (rows 80..127 of each block — the "cross-section gap") to reach its
//    consumers: the next hash's message words, the next block's chained Hin,
//    or the fp4 lanes.
//
//  * SHIFT-REGISTER BUSES ACROSS THE GAPS. On the gap rows of blocks 1/3/5
//    (and 7), HOUT is shifted word-by-word past a reused bit bank (bank 6)
//    that decomposes each fronted word; the recomposition binds the bits to
//    the bus, and a second (linear) recomposition — identity, ^0x36, ^0x5c,
//    or byte-reversed — tail-inserts the transformed word into MBUSA/MBUSB/
//    LANEBUS. The buses hold across the intervening rows and shift-feed the
//    destination block's first 8 word loads (or the Poseidon input).
//
//  * PADDING/LENGTH ENFORCEMENT. seed_len is PUBLIC (16..111 bytes; covers
//    BIP39's 64, BIP32 master seeds 16..64, QD4 recovery seeds >= 32, at a
//    fixed 8-block shape). All fully-public padding/length words are pinned
//    via the public-word control column; when seed_len is not word-aligned
//    the single mixed word (seed bytes || 0x80 || zeros) is enforced by
//    public boundary pins on its wm15 bit-bank cells at the row where the
//    schedule decomposes it, leaving exactly the seed bytes free.
//
//  * CANONICITY AT EVERY PRIVATE SEAM. sha_air's soundness argument leaned on
//    public boundary pins for Hin/Hout; removing them opens carry-slack
//    holes, which this AIR closes explicitly: (a) the last round's a'/e'
//    (never decomposed by sha_air's round flow) are bit-decomposed in banks 0/1 of
//    the following gap row, forcing the feed-forward inputs exact; (b) the
//    d/h-slot words (3 and 7) of a privately-chained Hin (blocks 5 and 7 —
//    the two words row 0's bank flow does not decompose) are bit-decomposed
//    in banks 6/7 at row 0, so a wrong feed-forward carry cannot smuggle a
//    +-2^32 shift through the chain; (c) the authority_secret -> commitment
//    handoff passes through the full bit decomposition of Hout words 0..3, and
//    each word's two 32-bit halves (hi = RecompHalf(bank6,1), lo =
//    RecompHalf(bank6,0)) are the eight rate limbs of the INJECTIVE 8x32-bit
//    packing. Each limb is a 32-bit recomposition, so it is < 2^32 < p and
//    canonical BY CONSTRUCTION — the byte->field map is injective with no range
//    gadget and no possible non-canonical alias. Residual benign malleability
//    (schedule words W[78]/W[79], whose only consumers are carry-absorbing
//    additions) is documented in the .cpp and does not affect the digest.
//
// leaf_context is a PUBLIC journal field here (the QD4 record format reconstructs it from
// the public locator; the BIP lists it "private" only in the sense that it is
// not carried on the wire). The verifier recomputes the expand-side public
// message words from it. Max degree 7 (the Poseidon S-box), inside the
// profile's MAX_CONSTRAINT_DEGREE 8.
//
// Ground truth: statement.cpp's DeriveAuthoritySecret/AuthorityCommitment
// (themselves CHMAC_SHA512- and fixture-locked) — the prover fails closed if
// its in-trace derivation disagrees, and the tests lock both fixture
// `authority_secret_derivation` vectors end to end.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_HKDF_AIR_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_HKDF_AIR_H

#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/stark_common.h>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace QSAVE::seedproof::hkdfair {

//! Magic bytes identifying a derivation proof: "STKD" (STK-Derivation).
static constexpr uint8_t HKDF_PROOF_MAGIC[4] = {'S', 'T', 'K', 'D'};
static constexpr uint8_t HKDF_PROOF_VERSION = 0x01;

//! Shared STK2 soundness profile (apples-to-apples with sha_air, secp_air and commit_air).
static constexpr uint32_t HKDF_BLOWUP_FACTOR = stark::REQUIRED_BLOWUP_FACTOR;
static constexpr uint32_t HKDF_NUM_QUERIES = stark::REQUIRED_NUM_QUERIES;
static constexpr uint32_t HKDF_GRINDING_BITS = stark::GRINDING_BITS;

//! Fixed shape: 8 SHA-512 blocks x 128 rows.
static constexpr uint32_t HKDF_TRACE_LENGTH = 1024;

//! Zero-knowledge blinding degree. Each committed column is masked
//! with r_c(x)*(x^N - 1) where deg(r_c) = HKDF_BLIND_DEGREE. This must be:
//!   * >= the number of off-domain openings of any single column
//!     (2 OOD frames + REQUIRED_NUM_QUERIES = 2 + 27 = 29) so those openings are
//!     an information-theoretically random, witness-independent vector; and
//!   * small enough that the masked DEEP-composition degree stays under the FRI
//!     bound MAX_CONSTRAINT_DEGREE*N: the Poseidon x^7 S-box lifts a masked
//!     column of degree N+B to degree 7(N+B), so deg(Q)=6N+7B must be < 8N,
//!     i.e. B < 2N/7 = 292. 64 sits with wide margin on both sides.
static constexpr uint32_t HKDF_BLIND_DEGREE = 64;
//! Committed columns: sha_air's 578 SHA-512 columns + 146 composition columns
//! (WIN 34, HBUS 16, HOUT 16, FF carries 16, MBUSA 16, MBUSB 16, LANE 8,
//! PSTATE 12, PSBOX 12). LANE grew 4->8 for the injective 8x32-bit packing.
static constexpr uint32_t HKDF_NUM_COLUMNS = 724;

//! Public seed-length scope: [16, 111] bytes keeps extract-inner at exactly
//! two SHA-512 blocks (128 + L + 1 + 16 <= 256) and covers every seed the QD4 record format
//! admits for the HD and recovery profiles.
static constexpr uint32_t HKDF_MIN_SEED_LEN = 16;
static constexpr uint32_t HKDF_MAX_SEED_LEN = 111;
//! leaf_context length cap: info = 23-byte label || context, plus the counter
//! byte, must fit one padded block (23 + ctx + 1 <= 111).
static constexpr uint32_t HKDF_MAX_CONTEXT_LEN = 87;

//! Deserialized derivation proof. Field order == serialized order.
struct HkdfStarkProof {
    uint32_t trace_length{0};
    uint32_t num_columns{0};
    uint32_t blowup_factor{0};
    uint32_t num_queries{0};
    uint32_t fri_layers{0};
    uint64_t grinding_nonce{0};

    //! Public journal: seed length, context length, claimed commitment Cx.
    //! leaf_context is NOT carried on the wire (private-witness
    //! posture). Only its length is journaled; the canonical bytes are supplied
    //! to the verifier out of band (the PPIH/public-locator reconstruction that
    //! the composition provides) and bound through the Fiat-Shamir transcript and the
    //! b5 public-word reconstruction.
    uint16_t seed_len{0};
    uint16_t ctx_len{0};
    std::vector<unsigned char> cx; //!< 32 bytes

    std::array<stark::Fp, stark::POSEIDON_CAPACITY> trace_commitment{};
    std::array<stark::Fp, stark::POSEIDON_CAPACITY> constraint_commitment{};
    std::vector<std::vector<stark::Fp>> ood_trace_evals; //!< [2][num_columns]
    std::vector<stark::Fp> ood_constraint_evals;         //!< [1]
    std::vector<std::array<stark::Fp, stark::POSEIDON_CAPACITY>> fri_commitments;
    std::vector<stark::Fp> fri_final_coeffs;
    std::vector<stark::QueryProof> queries;
};

//! Exact serialized proof byte length, independent of leaf_context (its
//! bytes are no longer serialized); the parameter is retained for call-site
//! compatibility and range-checks the context length. 0 for out-of-scope inputs.
uint64_t HkdfProofExactLength(size_t ctx_len);

//! Deserialize; validates all pinned parameters and rejects trailing bytes.
bool DeserializeHkdfProof(std::span<const unsigned char> data, HkdfStarkProof& proof);

//! PROVE (not on the consensus path) that the public Cx is
//! COMMIT(HKDF(wallet_seed, leaf_context)) per the QD4 record format, with `wallet_seed` a
//! PRIVATE committed witness, bound to `binding32` (the 32-byte PPIH-slot
//! transcript binding, shape parity with sha_air, secp_air and STK2). On success returns the
//! serialized proof and writes the 32-byte commitment to `cx_out`. The seed,
//! PRK, digests and authority_secret never enter the journal or any public
//! column; secret-bearing scratch is cleansed on every return path. Fails
//! closed (empty) on any inconsistency, including a native cross-check of the
//! derivation against statement.cpp and a full constraint evaluation over the
//! built trace.
std::vector<unsigned char> ProveAuthorityDerivation(std::span<const unsigned char> wallet_seed,
                                                    std::span<const unsigned char> leaf_context,
                                                    std::span<const unsigned char> binding32,
                                                    std::vector<unsigned char>& cx_out);

//! TEST-ONLY ADVERSARIAL PROVER. Builds a complete, well-formed proof whose
//! committed witness is the honest derivation of `wallet_seed` but whose
//! PUBLIC journal claims `forced_cx32` — i.e. the seed-level attack: a foreign
//! seed paired with a victim's Cx. It runs the full pipeline (Fiat-Shamir
//! transcript, boundary set and grinding are all built for the FORCED Cx) and
//! deliberately skips the prover's fail-closed self-check, so rejection can
//! only come from the VERIFIER's in-circuit checks. Exists solely so the tests
//! can prove the verifier (not the prover gate) kills the attack; never wired
//! anywhere else.
std::vector<unsigned char> ProveAuthorityDerivationForgedCx(std::span<const unsigned char> wallet_seed,
                                                            std::span<const unsigned char> leaf_context,
                                                            std::span<const unsigned char> forced_cx32,
                                                            std::span<const unsigned char> binding32);

//! TEST-ONLY. Identical to ProveAuthorityDerivation but with the trace
//! blinding DISABLED (a leaky pipeline). Exists solely so the ZK
//! tests can run the opening-based seed/authority-secret recovery
//! against an unblinded proof and show it succeeds — then show the SAME attack
//! fails against the blinded proof. Never wired anywhere else.
std::vector<unsigned char> ProveAuthorityDerivationUnblinded_TESTONLY(
    std::span<const unsigned char> wallet_seed,
    std::span<const unsigned char> leaf_context,
    std::span<const unsigned char> binding32,
    std::vector<unsigned char>& cx_out);

//! TEST-ONLY. Builds a well-formed production-shape proof but adds `delta` to the
//! committed cell (row, col) and SKIPS the prover self-check, so rejection can
//! only come from the VERIFIER. Exists so the malleability test can show
//! that a mutated inert gap cell is rejected.
std::vector<unsigned char> ProveAuthorityDerivation_GapMutate_TESTONLY(
    std::span<const unsigned char> wallet_seed,
    std::span<const unsigned char> leaf_context,
    std::span<const unsigned char> binding32,
    uint32_t row, uint32_t col, uint64_t delta);

//! TEST-ONLY. The mask key derivation, exposed so a test can prove the key
//! absorbs the FULL statement (binding, seed_len, leaf_context, cx) and the seed
//! — not just opaque binding32. Returns the 64-byte SHA-512 blind key.
std::array<unsigned char, 64> DeriveBlindKey_TESTONLY(
    std::span<const unsigned char> wallet_seed,
    std::span<const unsigned char> binding32,
    uint32_t seed_len,
    std::span<const unsigned char> leaf_context,
    std::span<const unsigned char> cx);

//! TEST-ONLY. The Fiat-Shamir out-of-domain point and the LDE query points a
//! verifier derives for a given proof, so a test can pair them with the column
//! openings the proof already carries (proof.ood_trace_evals and
//! proof.queries[q].trace_values) and run the linear-algebra recovery attack.
struct HkdfOodQueryPoints {
    stark::Fp z{};
    stark::Fp z_g{};
    std::vector<stark::Fp> query_x; //!< num_queries LDE points, in query order
};
bool ComputeOodAndQueryPoints_TESTONLY(const HkdfStarkProof& proof,
                                       std::span<const unsigned char> binding32,
                                       std::span<const unsigned char> leaf_context,
                                       HkdfOodQueryPoints& out);

//! TEST-ONLY. The commitment-window landmarks the recovery attack targets: the
//! first Poseidon-state column and the trace rows where the authority_secret
//! fp4 lanes (input) and the public Cx (output) sit.
struct HkdfCommitmentLayout {
    uint32_t col_pstate;   //!< first Poseidon state column
    uint32_t row_pose_in;  //!< row holding fp4(authority_secret) in lanes 0..3
    uint32_t row_pose_out; //!< row holding fp4(Cx) in lanes 0..3
};
HkdfCommitmentLayout HkdfCommitmentLayout_TESTONLY();

//! VERIFY a deserialized derivation proof. `leaf_context` is supplied out
//! of band (the canonical PPIH/public-locator reconstruction, not carried on the
//! wire); the verifier binds it by (a) requiring leaf_context.size() == the
//! journaled ctx_len, (b) absorbing it into the Fiat-Shamir transcript, and (c)
//! reconstructing the b5 public message words from it. It recomputes every
//! public control column and boundary value from (seed_len, leaf_context, Cx)
//! and the binding, then runs the full Fiat-Shamir replay, the OOD composition
//! identity, Merkle paths, FRI + final degree bound and grinding. A wrong context
//! diverges the transcript and the b5 reconstruction -> reject. Fail-closed.
bool VerifyAuthorityDerivationProofCore(const HkdfStarkProof& proof,
                                        std::span<const unsigned char> binding32,
                                        std::span<const unsigned char> leaf_context);

//! Constraint-count statistics for the measurement report (pure function).
struct HkdfAirStats {
    uint32_t num_columns;
    uint32_t transition_constraints; //!< all non-boundary constraint instances
    uint32_t boundary_constraints;   //!< for a word-aligned seed (mixed-word pins add 64-8*(L%8))
    uint32_t max_constraint_degree;
    uint32_t rows;
};
HkdfAirStats GetHkdfAirStats();

// ============================================================================
// SEED<->AUTHORITY BINDING (clause-1 half) — the in-circuit C_seed gadget over
// hkdf_air's b1 PRIVATE wallet-seed block (the extract-inner HMAC's seed block,
// M = wallet_seed || sha-pad). It CALLS the
// SHARED clause-independent gadget (cseedair::, extracted from ckd_air's clause-2
// half) and journals the shared commitment
//
//   C_seed = Poseidon([ DOMAIN_TAG_CSEED, Fp(seed_len), <injective BE-32 seed lanes> ])
//
// BOTH clause-2 (ckd_air) and clause-1 (here) journal C_seed and are checked
// EQUAL at composition (anti-splice: the derivation-path seed IS the registered-
// authority seed). Because both clauses call the SAME shared gadget, C_seed is
// BYTE-IDENTICAL by construction; only the PER-CLAUSE live-wire binding (input_bound
// + length_tie, reading hkdf_air's OWN b1 COL_WIN at its OWN seed row 143) is here.
//
// SINGLE-BLOCK for the 16-byte fixture (TV1): input = [tag, Fp(16), 4 lanes] = 6
// elements <= rate 8 -> a SINGLE Poseidon permutation. ARCHITECTED as the sponge's
// FIRST BLOCK (the shared sub-trace builder loops over rate-8 blocks; NBLK == 1 for
// TV1), extensible to the N-block 64-byte BIP39 case (the shared multi-block
// generalization + masking live ONCE in cseed_air).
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
//    message-word cells the extract-inner HMAC consumes (bytes [0..seed_len)).
//  * cseed_matches_ref: journal C_seed == ComputeCseed(wallet_seed) (== bf9f6543..
//    for TV1) — SAME value as clause-2, that identity being the point.
//
// PURE ADDITION: the C_seed permutation is a DECOUPLED
// sub-trace bound to the live b1 seed wires; the b0..b7 derivation trace, its
// EmitConstraints, BuildBoundary and every existing hkdf_air test are BYTE-IDENTICAL
// and untouched. DEFERRED (SHARED, in cseed_air): the C_seed Poseidon STATE+SBOX
// secret lanes MUST be masked by the blinding at the STARK-prove pass (+ a
// seed-recovery-on-openings negative). The journal C_seed / seed_len stay PUBLIC.

//! Result of the C_seed gadget over hkdf_air b1 seed block. Native-green
//! == every bool true and cseed == ComputeCseed(wallet_seed).
struct CseedB1Result {
    bool built{false};             //!< hkdf_air plan/witness/trace built, fail-closed cross-checks held
    bool sha_check_passed{false};  //!< hkdf_air CheckTrace: EVERY selector*residual == 0 + boundary pins
    bool rounds_ok{false};         //!< shared C_seed Poseidon rounds + inter-block absorption all hold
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
//! hkdf_air's b1 seed. Builds the hkdf_air trace for `wallet_seed`/`leaf_context` (the
//! EXISTING prover path, byte-for-byte UNCHANGED), then builds the SHARED C_seed
//! Poseidon sub-trace (cseedair::) over the LIVE b1 seed, input-bound to the b1
//! message words at row 143, length-tied to b1's sha-pad length. Native-green ==
//! every bool true and cseed == ComputeCseed(wallet_seed). ADDITIVE: no existing
//! hkdf_air column/constraint/boundary/test is touched; the secret C_seed sub-trace
//! defers blinding to the STARK-prove pass. Fail-closed.
CseedB1Result SelfCheckCseedOverB1_TESTONLY(std::span<const unsigned char> wallet_seed,
                                            std::span<const unsigned char> leaf_context,
                                            std::span<const unsigned char> binding32);

//! TEST-ONLY LIVE-WIRE negative: build the hkdf_air trace,
//! then assemble the C_seed input over `wrong_seed` (SAME length, different bytes) as
//! an INTERNALLY consistent input (its own sub-trace + cross-lock pass), and check
//! the LIVE-WIRE binding to the b1 seed message words REJECTS it (wrong lanes != M0..
//! at the b1 seed row) while the length tie still holds. Returns true iff rejected.
//! `wrong_seed` must differ from `wallet_seed` and match its length.
bool CseedWrongSeedRejected_TESTONLY(std::span<const unsigned char> wallet_seed,
                                     std::span<const unsigned char> leaf_context,
                                     std::span<const unsigned char> binding32,
                                     std::span<const unsigned char> wrong_seed);

//! TEST-ONLY ZERO-PAD != SHA-PAD catch: proves that copying b1's 0x80 sha-pad byte
//! into a seed lane DIVERGES from ComputeCseed. (a) TV1 (16B): the correct 4-lane
//! input hashes to bf9f6543.., and a 5th lane sourced from b1's 0x80 pad word makes
//! it differ. (b) a non-word-aligned seed: the correct final PARTIAL lane zero-pads
//! its low bytes (high byte == the seed's last byte) and matches ComputeCseed, while
//! a 0x80-contaminated final lane does not. Returns true iff BOTH leaks are caught.
//! (Shared gadget, so identical to ckd_air's clause-2 catch — the point of sharing.)
bool CseedPadLeakCaught_TESTONLY();

} // namespace QSAVE::seedproof::hkdfair

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_HKDF_AIR_H
