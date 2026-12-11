// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE seed-derivation clause-2: the LEAF-BINDING SEGMENT.
//
// The leaf segment of the QD4 composition. For a leaf PRIVATE key `leaf_priv`
// it proves the whole map from the secret to its Bitcoin P2WPKH address AND
// journals the in-circuit commitment the derivation chain (the chain verifier) binds to:
//
//   P_leaf = leaf_priv * G                       (EXISTING complete-formula k*G AIR)
//   serP   = serP(P_leaf)  (33-byte compressed)  (EXISTING SerpCompressed, libsecp-locked)
//   HASH160 = RIPEMD160(SHA256(serP))            (SHA-256: EXISTING sha_air; RIPEMD-160: ripemd160_air)
//   P2WPKH : the 20-byte HASH160 is the v0 witness program
//            -> scriptPubKey = OP_0 <20-byte program>  (0x0014 || program)
//   C_k(leaf_priv) = Poseidon(pack8_BE(leaf_priv))     (EXISTING single-permutation gadget)
//
// This module is ADDITIVE and READ-ONLY on the existing AIRs (ec_complete_air,
// sha_air) and ripemd160_air: it runs each one's OWN native check and
// composes their PUBLIC journal fields. It mirrors the a4c2_verifier pattern
// (a segment result struct + a native own-check + tests + CMake wiring).
//
// ===================  THE C_k LIVE-WIRE BINDING (crux)  =====================
//
// C_k(leaf_priv) is NOT a free/aux input: it is journaled by the EXISTING
// KgSegmentCkNativeCheck gadget, whose row-0 Poseidon rate lanes are constraint-
// bound to pack8_BE(KG_COL_SBL_final) — the SAME no-slack "scalar-so-far"
// register the k*G ladder consumes as leaf_priv (ec_complete_air.cpp: the
// doubling recurrence at the SBL recomposition + the readout row; the binding is
// KgCkGadgetCheck::input_bound, "#1: row0 STATE[0..7] == pack8_BE(SBL_final)").
// So C_k commits the LIVE leaf_priv wire whose pubkey is P_leaf — the same
// live-wire discipline as ckd_air's HardenedKparCkInputBound — which is what makes
// C_k(leaf_priv) == 290c492a... a REAL binding (with it the chain verifier's leaf_ck
// need not be a verifier-side recompute). The recomposition-slack negative
// (KgCkRecompositionSlackRejected) is the attack that pins it: a C_k input other
// than the ladder's scalar REJECTS.
//
// ================================ SCOPE =================================
//
// NATIVE-GREEN FAST-LOOP ONLY (no STARK trace/boundary/FRI this pass). At the
// native fast-loop the SHA-256 step's VALUE is its libbitcoin_crypto ground truth
// (CSHA256 — the SAME ground truth the existing sha_air locks to); its in-circuit
// proof is the existing sha_air AIR, composed at the STARK-prove pass. The
// RIPEMD-160 half of HASH160 is genuinely in-circuit here (ripemd160_air).
//
// BLINDING (DEFERRED to the STARK-prove pass): the SECRET lanes —
// leaf_priv through the k*G ladder, the SHA-256/RIPEMD-160 message/state lanes,
// the C_k Poseidon intermediates — all need DeriveBlindKey/BlindColumn masking +
// a k-recovery-on-openings negative at the prove pass.
//
// JOURNAL POSTURE — NATIVE-MEASUREMENT vs COMPOSED-RECOVERY.
// This native fast-loop journals serP / P / SHA256(serP)
// as PUBLIC for MEASUREMENT — legitimate HERE (it measures and locks the primitive,
// not a recovery). But in the COMPOSED RECOVERY prover those are SECRET per the QD4
// threat model: serP IS the compressed pubkey, and a revealed pubkey lets a quantum
// attacker derive the private key — the exact attack QD4 prevents. The composed
// recovery public journal is {record, address (hash160 + script_pubkey)} ONLY, so
// this measurement journal is SUPERSEDED in composition: the composed prover must
// NOT serialize serP / P / SHA256(serP) into its public output. (C_k is public per
// segment under SEGMENT, and an internal blinded wire under MONOLITHIC.)

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_LEAF_BINDING_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_LEAF_BINDING_H

#include <consensus/qsave/seedproof/ec_complete_air.h>

#include <array>
#include <cstdint>
#include <span>

namespace QSAVE::seedproof::leafbinding {

using eccomplete::AffinePoint;

//! The leaf-binding segment's PUBLIC result: the journal fields + the outcome of
//! each composed gadget's OWN native check. Carries no secret witness.
struct LeafBindingResult {
    bool built{false};             //!< leaf_priv valid (< n) and all sub-traces constructed

    // per-gadget own-circuit outcomes (each its OWN existing native check):
    bool kg_point_locked{false};   //!< P_leaf readout == k*G (existing k*G AIR)
    bool ck_input_bound{false};    //!< #1 LIVE-WIRE: C_k gadget row0 lanes == pack8_BE(SBL_final leaf_priv register)
    bool ck_in_circuit{false};     //!< C_k Poseidon rounds + output bound + SBL<n + matches ComputeCk(leaf_priv)
    bool serp_canonical{false};    //!< serP == SerpCompressed(P_leaf) (canonical parity byte)
    bool ripemd_in_circuit{false}; //!< RIPEMD-160 AIR check_passed AND digest == its oracle
    bool own_check_ok{false};      //!< AND of all of the above (the segment's own native verdict)

    // Journal fields (NATIVE-MEASUREMENT posture — legitimate here). NOTE: in the
    // COMPOSED RECOVERY prover these are NOT all public — P / serp / sha256 are
    // SECRET (the pubkey chain; see the blinding / threat-model note above) and must
    // NOT enter the composed public journal; only hash160 + script_pubkey are public
    // there. C_k (ck) is public per segment under SEGMENT, internal under MONOLITHIC.
    AffinePoint P{};                              //!< P_leaf = leaf_priv*G
    std::array<unsigned char, 33> serp{};         //!< serP(P_leaf)
    std::array<unsigned char, 32> sha256{};       //!< SHA256(serP) (value; in-circuit = existing sha_air)
    std::array<unsigned char, 20> hash160{};      //!< HASH160 = the 20-byte P2WPKH v0 witness program
    std::array<unsigned char, 22> script_pubkey{};//!< OP_0 <20-byte program> == 0x0014 || hash160
    std::array<unsigned char, 32> ck{};           //!< C_k(leaf_priv) == Poseidon(pack8_BE(leaf_priv))

    // LEAF-HANDOFF register surface (ADDITIVE, collision-immune). The 8
    // pack8_BE rate lanes the leaf C_k gadget input-binds to the k*G ladder's no-slack
    // leaf-key register (KG_COL_SBL_final). SURFACED — not newly computed: it is the
    // ScalarCkGadget's own `input_lanes` (ec_complete_air CkGadgetOverScalar, the SAME
    // gadget-shape the C_k live-wire uses), == pack8_BE(leaf_priv). It equals the value
    // `ck_input_bound` ties to the ladder (SBL_final == canonical limbs of leaf_priv,
    // by ScalarLtN + the no-slack recomposition). This is what the end-to-end leaf-
    // handoff compares — an IN-CIRCUIT REGISTER equality against the chain step4 child
    // key register (pack8_BE(COL_C2_KI)) — REPLACING the C_k VALUE leaf-tie, consistent
    // with the four monolithic chain boundaries and collision-immune. Meaningful only
    // when `ck_input_bound` holds (part of own_check_ok); zero otherwise.
    std::array<stark::Fp, 8> leaf_input_lanes{}; //!< pack8_BE(leaf key) — the k*G-ladder-bound leaf-key register lanes

    uint32_t kg_columns{0};     //!< existing k*G AIR width (shape identity)
    uint32_t ripemd_columns{0}; //!< RIPEMD-160 AIR width
};

//! Build the leaf-binding segment's PUBLIC result by running each composed
//! gadget's OWN native circuit for `leaf_priv32` (`nbits`-bit ladder): the
//! existing k*G AIR (-> P_leaf), the existing LIVE-WIRE Poseidon C_k gadget
//! (-> C_k, bound to the ladder's leaf_priv register), serP, and the
//! RIPEMD-160 AIR over SHA256(serP) (-> HASH160 -> P2WPKH). `own_check_ok` is
//! true iff every sub-check passed and the journal was reproduced. Fail-closed.
LeafBindingResult BuildLeafBinding(std::span<const unsigned char> leaf_priv32, uint32_t nbits);

//! Verify a leaf-binding result against an EXPECTED P2WPKH witness program (the
//! 20-byte HASH160 ground truth). Returns true iff the segment's own native check
//! passed AND its journaled program + scriptPubKey match `expected_program`.
//! A tampered program/address (or any own-check failure) REJECTS. Fail-closed.
bool VerifyLeafBindingProgram(const LeafBindingResult& seg,
                              std::span<const unsigned char> expected_program20);

// ============================================================================
// Composite Perfect-ZK Leaf STARK (leaf_priv -> P -> serP ->
// SHA-256 -> RIPEMD-160 -> HASH160 / P2WPKH scriptPubKey).
//
// Proves the ENTIRE leaf map in ONE single perfect-ZK STARK proof (W = 2127
// columns x N = (nbits+1)*32 rows; trace masking B=64 on every column +
// FRI randomizer R(X) of degree < 8*N).
//
// PUBLIC JOURNAL: ONLY hash160 (20 B) and script_pubkey (22 B = 0x0014||hash160).
// SECRET & MASKED: leaf_priv, P=(px,py), serP (33 B), SHA256(serP) (32 B).
// Calls ec_complete_air, sha_air, and ripemd160_air constraints VERBATIM.
// ============================================================================
static constexpr uint8_t LEAF_STARK_MAGIC[4] = {'S', 'T', 'K', 'L'};
static constexpr uint8_t LEAF_STARK_VERSION = 0x01;
static constexpr uint32_t LEAF_STARK_COLUMNS = 2127;
static constexpr uint32_t LEAF_STARK_BLIND_DEGREE = 64;

struct LeafStarkPublicOutput {
    uint32_t nbits{0};
    std::array<unsigned char, 20> hash160{};
    std::array<unsigned char, 22> script_pubkey{};
};

struct LeafStarkResult {
    bool built{false};
    uint32_t rows{0};
    uint32_t columns{0};
    uint64_t proof_bytes{0};
    LeafStarkPublicOutput pub{};
    std::vector<unsigned char> proof;
};

//! PROVE the composite Leaf STARK for `leaf_priv32` (nbits+1 must be a power of
//! two >= 8, e.g. 7 for 256-row fast tests, 255 for 8192-row 255-bit keys,
//! 511 for 16384-row full 256-bit keys). Fail-closed.
LeafStarkResult ProveLeafStark(std::span<const unsigned char> leaf_priv32,
                               uint32_t nbits,
                               std::span<const unsigned char> binding32,
                               bool blind = true,
                               std::vector<uint32_t>* blinded_cols_out = nullptr,
                               bool tamper_serp = false,
                               bool tamper_sha_to_ripe = false,
                               bool tamper_rand_degree = false);

//! VERIFY a serialized Composite Leaf STARK proof against the expected 20-byte
//! HASH160 and 32-byte transcript binding. Fail-closed.
bool VerifyLeafStark(std::span<const unsigned char> proof_bytes,
                     std::span<const unsigned char> expected_hash160_20,
                     std::span<const unsigned char> binding32);

//! Extract ONLY the public output from a serialized Leaf STARK proof (for
//! journal-privacy inspection and caller readout). Fail-closed.
bool ExtractLeafStarkPublic(std::span<const unsigned char> proof_bytes,
                            LeafStarkPublicOutput& out);

} // namespace QSAVE::seedproof::leafbinding

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_LEAF_BINDING_H
