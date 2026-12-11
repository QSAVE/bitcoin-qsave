// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE Unified Seed Proof (Single Row-Stacked Narrow STARK).
//
// Proves the COMPLETE three-clause QSAVE P2WPKH seed-derivation statement in
// ONE zero-knowledge STARK proof (<= 650 base columns x 2^16 rows, zero external
// join commitment). Field, query count, proven security level and proof size are
// stated in unified_stark_engine.h:
//
//   Clause 1: wallet_seed -> HKDF-Extract-SHA512("QD4/v1/root") -> qd4_root
//             -> HKDF-Expand-SHA512("QD4/v1/authority-secret" || leaf_context, 32)
//             -> authority_secret -> QD4-POK-v2 Poseidon -> Cx.
//   Clause 2: SAME wallet_seed -> BIP32 Master -> 5 CKD steps (m/84'/c'/a'/ch/i)
//             -> ALL THREE 256-bit secp256k1 k*G ladders (2 non-hardened parents
//             + leaf) -> compressed serP -> SHA-256 -> RIPEMD-160 -> HASH160
//             -> P2WPKH scriptPubKey (0x0014 || HASH160).
//   Clause 3: Full public inputs + verifier-computed PPIH bound via Fiat-Shamir.
//
// PUBLIC OUTPUT: strictly {qd4_header_core, leaf_index, cx, spent_script_pub_key,
// spent_amount, source_family, ppih}. Every upstream value (wallet_seed, master/
// child keys, chain codes, P, serP, SHA256(serP), qd4_root, authority_secret) is
// SECRET, masked (72 random tail rows, blinded composition chunks, FRI randomizer), and absent from the
// proof's public output.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_UNIFIED_SEED_STARK_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_UNIFIED_SEED_STARK_H

#include <consensus/qsave/seedproof/statement.h>

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace QSAVE::seedproof::unified {

//! Strictly bounded consensus public inputs for one P2WPKH seed-derivation proof.
//! Matches the public inputs of the seed-derivation draft.
struct UnifiedSeedPublicInputs {
    std::array<uint8_t, 16> qd4_header_core{};     //!< QD4 header core (incl. 8-byte locator)
    uint32_t leaf_index{0};                         //!< QD4 leaf index (0 for single-leaf)
    std::array<uint8_t, 32> cx{};                   //!< QD4-POK-v2 Poseidon authority commitment
    std::vector<uint8_t> spent_script_pub_key{};    //!< exact scriptPubKey of the family: 22-byte P2WPKH (0x0014||h160), 25-byte P2PKH (76 a9 14||h160||88 ac) or 23-byte P2SH (a9 14||HASH160(0x0014||h160)||87)
    uint64_t spent_amount{0};                       //!< spent prevout amount (sats)
    SourceFamily source_family{SourceFamily::P2WPKH}; //!< P2WPKH (0x02, BIP84), P2PKH (0x00, BIP44) or P2SH-P2WPKH (0x01, BIP49); must equal the locator's family
    std::array<uint8_t, 32> ppih{};                 //!< verifier-computed proof_public_inputs_hash
};

struct UnifiedSeedProofResult {
    bool ok{false};
    std::string error;
    uint32_t width{0};
    uint32_t aux_width{0};
    uint32_t rows{0};
    uint64_t proof_bytes{0};
    double prove_seconds{0.0};
    std::vector<uint8_t> proof;
};

//! Maximum accepted serialized proof length on the consensus path: the largest a
//! proof of this statement can be (W = 450, K = 26, N = 2^16, blowup 128, q = 30,
//! 4 chunks + randomizer, 5 FRI layers, 64 remainder coefficients), reached only if
//! no two Merkle paths share a node:
//!        4 magic + 3 * 32 roots + 957 * 24 out-of-domain values
//!      + 5 * 32 FRI roots + 64 * 24 remainder + 8 nonce               =  24,772
//!      + 30 * 8 * (450 + 78 + 15) opened rows                         = 130,320
//!      + 3 * 30 * 23 * 32 paths                                       =  66,240
//!      + 5 * 30 * 4 * 24 FRI values                                   =  14,400
//!      + 30 * 32 * (21 + 19 + 17 + 15 + 13) FRI paths                 =  81,600
//!      = 317,332 bytes.
//! Carried as witness data at 1 weight unit per byte with its 20-byte
//! wire prefix, the largest possible proof weighs 317,352 units, under the 400,000
//! standardness limit. Measured proofs are smaller (paths share nodes).
static constexpr size_t UNIFIED_MAX_PROOF_BYTES = 317332;
static_assert(UNIFIED_MAX_PROOF_BYTES + 20 <= 400000, "largest proof with its wire prefix must fit one standard transaction as witness data");
//! Taproot. The P2TR shape has 2^17 rows: every Merkle path is
//! one node longer and the remainder has 128 coefficients. Same count as above:
//!        4 + 3 * 32 + 957 * 24 + 5 * 32 + 128 * 24 + 8                  =  26,308
//!      + 30 * 8 * (450 + 78 + 15) opened rows                         = 130,320
//!      + 3 * 30 * 24 * 32 paths                                       =  69,120
//!      + 5 * 30 * 4 * 24 FRI values                                   =  14,400
//!      + 30 * 32 * (22 + 20 + 18 + 16 + 14) FRI paths                 =  86,400
//!      = 326,548 bytes; with the 20-byte wire prefix 326,568 weight units.
static constexpr size_t UNIFIED_MAX_PROOF_BYTES_P2TR = 326548;
static_assert(UNIFIED_MAX_PROOF_BYTES_P2TR + 20 <= 400000, "largest P2TR proof with its wire prefix must fit one standard transaction as witness data");
//! The cap for one source family. The three 2^16 shapes keep UNIFIED_MAX_PROOF_BYTES.
inline size_t UnifiedMaxProofBytes(SourceFamily family)
{
    return family == SourceFamily::P2TR_KEY_PATH ? UNIFIED_MAX_PROOF_BYTES_P2TR : UNIFIED_MAX_PROOF_BYTES;
}
//! QD4 record format, header_core byte 7: the one source profile defined (QD4-BIP322-FULL-v1).
//! Any other value is refused.
static constexpr uint8_t UNIFIED_QD4_SOURCE_PROFILE_ID = 0x01;

//! Derive the canonical public inputs (Cx, scriptPubKey, leaf_context) from a wallet seed
//! and QD4 header core (helper for wallet / test construction). Fail-closed.
bool BuildUnifiedPublicInputs(std::span<const uint8_t> wallet_seed64,
                              std::span<const uint8_t> qd4_header_core16,
                              uint32_t leaf_index,
                              uint64_t spent_amount,
                              std::span<const uint8_t> ppih32,
                              UnifiedSeedPublicInputs& pub_out);

//! PROVE the complete unified P2WPKH seed-derivation proof in ONE single row-stacked
//! narrow STARK. `wallet_seed64` must be 64 bytes (BIP39 seed). Fail-closed.
//!
//! `prover_entropy32` is 32 bytes the caller draws fresh from the operating system for
//! this proof. It is required and has no default, so that a caller
//! cannot forget it. This library is consensus code and does not read the system RNG
//! itself. The masks are derived from the seed AND this entropy AND the whole statement,
//! parameter set and witness: with good entropy every proof is independent of every
//! other; with bad or repeated entropy the masks are still secret and still never
//! shared between two different proofs. Proofs are therefore not reproducible unless
//! the caller repeats the entropy.
UnifiedSeedProofResult ProveUnifiedSeedStark(std::span<const uint8_t> wallet_seed64,
                                             const UnifiedSeedPublicInputs& pub,
                                             std::span<const uint8_t> prover_entropy32);

//! The prover and the verifier take no test switch:
//! there is no argument that corrupts the witness, skips the prover's own check of it, or
//! drops the check of Cx. The negative tests reach those through the test-only interface
//! in src/test/qsave_seedproof_dishonest_prover.h, which is not compiled into the node.
//!
//! VERIFY a serialized unified P2WPKH seed-derivation proof against `pub`.
//! Enforces all 5 BIP public-input bindings (record reconstruction, path-locator
//! consistency, leaf-context/script agreement, one seed in-circuit, verifier-computed
//! PPIH binding) plus the full STARK proof. Bounded memory and time; fail-closed.
bool VerifyUnifiedSeedStark(std::span<const uint8_t> proof_bytes,
                            const UnifiedSeedPublicInputs& pub,
                            std::string& why_out);

//! Extract ONLY the public header embedded in the serialized proof (if any) for
//! journal-privacy inspection. Note: the proof itself carries ZERO secret fields and
//! binds `pub` via Fiat-Shamir preamble (the verifier supplies `pub` from chain data).
bool ValidateUnifiedProofEnvelope(std::span<const uint8_t> proof_bytes);
//! The same check with the size cap of one source family.
bool ValidateUnifiedProofEnvelopeFor(SourceFamily family, std::span<const uint8_t> proof_bytes);

} // namespace QSAVE::seedproof::unified

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_UNIFIED_SEED_STARK_H
