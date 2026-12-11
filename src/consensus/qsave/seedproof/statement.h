// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE seed-derivation automatic second factor — NATIVE statement core.
//
// This is the C++ port of the locked Rust reference statement for the
// three-clause statement of the seed-derivation draft:
//
//   1. Seed derivation.  Cx = COMMIT(authority_secret), authority_secret =
//      HKDF-Expand-SHA512(qd4_root, "QD4/v1/authority-secret"||leaf_context, 32),
//      qd4_root = HKDF-Extract-SHA512("QD4/v1/root", wallet_seed)  (QD4 record format).
//      COMMIT is the existing Goldilocks/Poseidon TraceHash — byte-identical to
//      stark::ComputeCommitment (prover.cpp) and the wallet computeCommitment.
//   2. Key derivation and script construction.  From the SAME wallet_seed:
//      BIP32 CKD along the path (hardened + non-hardened + the invalid-child
//      rule), secp256k1 public key, and the exact scriptPubKey for the family —
//      P2PKH / P2SH-P2WPKH / P2WPKH via HASH160, P2TR key-path via the
//      BIP341/BIP86 tweak of the EVEN-Y lift of the internal key. The
//      constructed script MUST equal spent_script_pub_key.
//   3. Transaction binding.  The journal binds the conditional-spending PPIH
//      (well-formedness here; the proof system binds the value).
//
// ROLE. This native core is (a) the relation the STK2 seed-proof AIR must
// arithmetize, (b) the prover-side gate — the STK2 prover REFUSES to prove a
// statement this function rejects (including the foreign-seed + victim-script
// attack, the reference's locked negative), and (c) the conformance surface
// checked against fixtures/seedproof_vectors (generated and self-verified by
// the Rust reference). It is NOT itself a zero-knowledge check: it sees the
// witness. Clause 2's in-circuit arithmetization is staged work (see
// test/util/qsave_seed_stark.h STATUS).
//
// No wallet/common dependencies: HMAC-SHA512/HASH160 come from src/crypto, EC
// from the vendored libsecp256k1 (both already linked by bitcoin_consensus).
// Statement evaluation handles SEED MATERIAL; callers own their input buffers
// and must memory_cleanse them. Internal secret-bearing scratch is cleansed on
// every return path.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_STATEMENT_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_STATEMENT_H

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace QSAVE::seedproof {

//! The four QD4 v1 single-key source families (QD4 record format; P2TR included).
//! Values are the canonical wire/field encoding (reference SourceFamily order).
enum class SourceFamily : uint8_t {
    P2PKH = 0,        // m/44'
    P2SH_P2WPKH = 1,  // m/49'
    P2WPKH = 2,       // m/84'
    P2TR_KEY_PATH = 3 // m/86'
};

//! One BIP32 path element. `index` is the un-hardened number; CKD applies the
//! 0x80000000 bit when `hardened` (reference PathElement).
struct PathElement {
    uint32_t index{0};
    bool hardened{false};
};

//! PRIVATE witness — never leaves the prover, never committed.
struct PrivateWitness {
    std::vector<unsigned char> wallet_seed; //!< pre-BIP32 seed (a seed, not an xprv)
    std::vector<PathElement> path;          //!< full path to the spent key
    std::vector<unsigned char> leaf_context; //!< QD4 leaf context (opaque here)
};

//! PUBLIC journal — every field is consensus-visible; the proof binds all of
//! them (reference PublicJournal).
struct PublicJournal {
    std::vector<unsigned char> cx;                  //!< authority commitment == claim commitment_id (32)
    std::vector<unsigned char> spent_script_pub_key; //!< exact spent scriptPubKey
    uint64_t spent_amount{0};                        //!< spent prevout amount (sats)
    SourceFamily source_family{SourceFamily::P2WPKH};
    std::vector<unsigned char> ppih;                 //!< conditional-spending proof_public_inputs_hash (32)
};

//! Why a statement was rejected (reference StatementError). OK == satisfied.
enum class StatementError {
    OK,
    SEED_TOO_SHORT,
    COMMITMENT_MISMATCH,
    SCRIPT_MISMATCH,
    UNSUPPORTED_FAMILY,
    PPIH_UNBOUND,
    BIP32_INVALID_CHILD,
};

// ---------------------------------------------------------------------
// Clause 1 — QD4 derivation + the parity-locked commitment
// ---------------------------------------------------------------------

//! QD4 authority secret: RFC 5869 HKDF over SHA-512, salt "QD4/v1/root",
//! info "QD4/v1/authority-secret" || leaf_context, 32-byte output.
void DeriveAuthoritySecret(std::span<const unsigned char> wallet_seed,
                           std::span<const unsigned char> leaf_context,
                           unsigned char out32[32]);

//! THE KEYSTONE: Cx = COMMIT(secret) under the chain commitment — 32 bytes ->
//! 4 Goldilocks Fp (8-byte LE each, reduced mod p) -> TraceHash -> first 4
//! lanes serialized LE. Byte-identical to stark::ComputeCommitment /
//! CommitmentToBytes and the wallet computeCommitment; locked by the
//! commitment_parity fixture vectors.
void AuthorityCommitment(const unsigned char secret32[32], unsigned char cx32[32]);

// ---------------------------------------------------------------------
// Clause 2 — BIP32 CKD + secp256k1 + script construction
// ---------------------------------------------------------------------

//! A derived BIP32 node: 32-byte private key + 32-byte chain code.
struct Bip32Node {
    unsigned char private_key[32];
    unsigned char chain_code[32];
};

//! Derive the node at `path` from `seed` (master via HMAC-SHA512("Bitcoin
//! seed"), then CKD per element; hardened uses the parent private key). Returns
//! false on the BIP32 invalid-child/master rule (I_L >= n or child == 0).
bool DeriveBip32Path(std::span<const unsigned char> seed,
                     std::span<const PathElement> path,
                     Bip32Node& out);

//! Compressed 33-byte secp256k1 public key for a valid private key. Returns
//! false if the private key is invalid.
bool CompressedPubKey(const unsigned char private_key[32], unsigned char out33[33]);

//! Build the exact scriptPubKey for `family` from the derived private key.
//! P2PKH/P2SH-P2WPKH/P2WPKH via HASH160 of the compressed key; P2TR key-path
//! via the BIP341/BIP86 tweak of the EVEN-Y lift of the x-only internal key.
//! Returns std::nullopt on an invalid key or (astronomically improbable)
//! invalid tap tweak.
std::optional<std::vector<unsigned char>> ScriptPubKeyForPrivate(
    SourceFamily family, const unsigned char private_key[32]);

//! Classify a raw scriptPubKey into the v1 family by exact shape (25-byte
//! P2PKH, 23-byte P2SH, 22-byte v0 keyhash program, 34-byte v1 taproot
//! program). Used by the consensus adapter so the declared source_family is
//! checked against the ACTUAL spent script, not trusted from the wire.
std::optional<SourceFamily> ClassifySpkFamily(std::span<const unsigned char> spk);

// ---------------------------------------------------------------------
// The composed statement
// ---------------------------------------------------------------------

//! Verify all three clauses (reference verify_statement, same order and same
//! rejection reasons). Returns OK iff the private witness satisfies the public
//! journal. This is the relation the STK2 AIR must prove; the STK2 prover
//! calls it as its refuse-to-prove gate.
StatementError VerifyStatementNative(const PublicJournal& pubj, const PrivateWitness& wit);

} // namespace QSAVE::seedproof

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_STATEMENT_H
