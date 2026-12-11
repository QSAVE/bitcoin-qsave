// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE QD4 recovery proof — NATIVE record-layer reconstruction
// primitives (native reference; no STARK, no in-circuit AIR).
//
// ROLE. The QD4 verifier and the seed-only restoration flow must
// recompute the public record-layer hashes — asset_hash, leaf_context, the
// registration_message and the use-authorization_message — from canonical
// deterministic-CBOR encodings of the protected asset and claim/use contexts.
// This module is the SHARED NATIVE REFERENCE for those computations: the exact
// byte-for-byte values a later in-circuit gadget (and the wallet) must reproduce.
// The reference values are locked by independent native KAT tests. The module is
// standalone: it touches no AIR.
//
// CONSTRUCTIONS (from the QD4 record format):
//   TH(tag,x) = SHA256(SHA256(UTF8(tag)) || SHA256(UTF8(tag)) || x); det. CBOR
//   locator (this module treats header_core as opaque 16 bytes)
//   asset_hash / leaf_context (leaf_context is TH over RAW bytes, not CBOR)
//   canonical asset_descriptor (deterministic CBOR map, uint keys 0..7)
//   registration_message + claim_context
//   use-authorization_message + use_context
//
// DETERMINISTIC CBOR (RFC 8949 "deterministic CBOR"): shortest-form argument
// (head) encoding; map keys sorted by their ENCODED-BYTE lexicographic order. For
// the small unsigned-integer keys used by every QD4 map (0..10) that order is the
// numeric order, but the encoder enforces the general rule so it is correct for
// any future key set. Only the four head types QD4 needs are implemented: unsigned
// integer, text string, byte string, and map.
//
// OPAQUE record_hash. In the recovery/migration use_context the record_hash
// (key 1) embeds a Poseidon commitment_root, and it is treated here as an OPAQUE
// 32-byte input.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_QD4_RECONSTRUCT_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_QD4_RECONSTRUCT_H

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace QSAVE::seedproof::qd4recon {

//! header_core is the record prefix, bytes 0..15 (16 bytes).
inline constexpr size_t HEADER_CORE_SIZE = 16;

// ========================= Tagged hash =========================

//! TH(tag, x) = SHA256( SHA256(UTF8(tag)) || SHA256(UTF8(tag)) || x ),
//! the Bitcoin/BIP340-style tagged SHA-256. `tag` is ASCII/UTF-8.
std::array<unsigned char, 32> TaggedHash(std::string_view tag,
                                         std::span<const unsigned char> x);

// ==================== Deterministic CBOR (RFC 8949) ======================

//! Append the CBOR head for (major, argument) using the shortest form.
void CborAppendHead(std::vector<unsigned char>& out, unsigned major, uint64_t arg);

//! Append a CBOR unsigned integer (major type 0).
void CborAppendUint(std::vector<unsigned char>& out, uint64_t value);

//! Append a CBOR text string (major type 3), UTF-8 payload.
void CborAppendText(std::vector<unsigned char>& out, std::string_view s);

//! Append a CBOR byte string (major type 2).
void CborAppendBytes(std::vector<unsigned char>& out, std::span<const unsigned char> b);

//! A deterministic CBOR map builder. Entries are accumulated as
//! (encoded-key, encoded-value) pairs and, on Finalize, sorted by encoded-key
//! bytes in lexicographic order (RFC 8949 canonical ordering) before the map
//! head and entries are emitted.
//!
//! FAIL-CLOSED on duplicate keys: canonical CBOR forbids repeated map keys, so
//! Finalize returns an EMPTY vector (an unambiguous reject signal — an empty map
//! is the single byte 0xa0, never empty) if two entries share an encoded key. A
//! divergent implementation that silently accepts a duplicate key therefore
//! differs from this reference.
class CborMap
{
public:
    void AddUintKeyUint(uint64_t key, uint64_t value);
    void AddUintKeyText(uint64_t key, std::string_view value);
    void AddUintKeyBytes(uint64_t key, std::span<const unsigned char> value);

    //! Serialize the canonical map (sorts entries by encoded key first).
    //! Returns {} (reject) if any two keys are equal.
    std::vector<unsigned char> Finalize() const;

private:
    std::vector<std::pair<std::vector<unsigned char>, std::vector<unsigned char>>> m_entries;
};

// ==================== Asset descriptor ===================

//! The QD4 v1 Bitcoin HD asset descriptor (script-scope fields 0..7).
//! Outpoint-specific fields 8..10 (scope 1) are not modelled by this module.
struct AssetDescriptor {
    std::string chain{"bitcoin"};                //!< key 0, text, exactly "bitcoin"
    uint64_t network_id{0};                       //!< key 1
    uint64_t source_family{0};                    //!< key 2
    uint64_t account{0};                          //!< key 3
    uint64_t change{0};                           //!< key 4, 0 or 1
    uint64_t address_index{0};                    //!< key 5
    std::vector<unsigned char> script_pub_key{};  //!< key 6, exact scriptPubKey
    uint64_t scope{0};                            //!< key 7, 0 for script scope
};

//! deterministic_cbor(asset_descriptor) — the canonical CBOR map.
std::vector<unsigned char> EncodeAssetDescriptor(const AssetDescriptor& d);

//! asset_hash = TH("QD4/v1/asset", deterministic_cbor(asset_descriptor)).
std::array<unsigned char, 32> ComputeAssetHash(const AssetDescriptor& d);

//! leaf_context = TH("QD4/v1/leaf-context",
//!                   header_core || uint32_be(leaf_index) || asset_hash).
//! NOTE: this preimage is RAW concatenated bytes, NOT a CBOR encoding.
std::array<unsigned char, 32> ComputeLeafContext(std::span<const unsigned char> header_core,
                                                 uint32_t leaf_index,
                                                 std::span<const unsigned char> asset_hash);

// ======================== HD locator ======================

//! Decoded HD locator. The locator is header_core bytes [8..15] read as a
//! big-endian u64, with the bit layout
//!   63-56 source_family | 55-40 account | 39 change | 38-8 item_index | 7-0 revision.
struct HdLocator {
    uint8_t  source_family{0};  //!< bits 63-56 (0 P2PKH, 1 P2SH-P2WPKH, 2 P2WPKH, 3 P2TR; 0xff reserved)
    uint16_t account{0};        //!< bits 55-40
    uint8_t  change{0};         //!< bit 39 (0 external / 1 internal)
    uint32_t item_index{0};     //!< bits 38-8 (31-bit address/batch index)
    uint8_t  revision{0};       //!< bits 7-0
};

//! Parse the locator from `header_core` (reads bytes [8..15] as a big-endian
//! u64). Fail-closed: returns false (`out` left default) if `header_core` has
//! fewer than HEADER_CORE_SIZE (16) bytes.
bool ParseHdLocator(std::span<const unsigned char> header_core, HdLocator& out);

//! Map a decoded locator + network to the implied BIP32 path
//!   [ 0x80000000|purpose, 0x80000000|coin_type, 0x80000000|account, change, item_index ]
//! per the source-family assignments (0->44' P2PKH, 1->49' P2SH-P2WPKH,
//! 2->84' P2WPKH, 3->86' P2TR key path). `network_id` selects coin_type (QD4 record format:
//! 0x00 mainnet -> 0; 0x01/0x02/0x03 test networks -> 1). Fail-closed: returns
//! false (`path` cleared) for a reserved/unknown source_family (0xff or > 3) or an
//! out-of-range network_id (> 3). `account`/`purpose`/`coin_type` are hardened;
//! `change`/`item_index` are not.
bool LocatorToBip32Path(const HdLocator& loc, uint8_t network_id, std::vector<uint32_t>& path);

//! Convenience: parse the locator from `header_core` AND derive the implied
//! BIP32 path, reading `network_id` from header_core[5]. This is the
//! record->path binding the QD4 composition asserts against the registered
//! (chain-derived) path. Fail-closed: returns false (`path` cleared) on a short
//! header_core, a reserved/unknown source_family, or an out-of-range network.
bool HeaderCoreToBip32Path(std::span<const unsigned char> header_core, std::vector<uint32_t>& path);

// ================= Registration message ==============

//! The reconstructed claim context (keys 0..3).
struct ClaimContext {
    uint64_t purpose{3};                          //!< key 0, exactly 3
    uint64_t action{0};                           //!< key 1, 0 register / 1 supersede
    std::vector<unsigned char> predecessor_root{}; //!< key 2, 32-byte or empty bstr
    std::string scheme_id{"QD4-HD-V1"};           //!< key 3, text, exactly "QD4-HD-V1"
};

//! deterministic_cbor(claim_context).
std::vector<unsigned char> EncodeClaimContext(const ClaimContext& c);

//! claim_context_hash = TH("QD4/v1/claim-context", deterministic_cbor(claim_context)).
std::array<unsigned char, 32> ComputeClaimContextHash(const ClaimContext& c);

//! authority_hash = TH("QD4/v1/authority", byte(authority_profile) || authority_commitment).
std::array<unsigned char, 32> ComputeAuthorityHash(uint8_t authority_profile,
                                                   std::span<const unsigned char> authority_commitment);

//! registration_message = TH("QD4/v1/registration",
//!   header_core || uint32_be(leaf_index) || asset_hash || authority_hash || claim_context_hash).
std::array<unsigned char, 32> ComputeRegistrationMessage(std::span<const unsigned char> header_core,
                                                         uint32_t leaf_index,
                                                         std::span<const unsigned char> asset_hash,
                                                         std::span<const unsigned char> authority_hash,
                                                         std::span<const unsigned char> claim_context_hash);

// ================ Use-authorization message =================

//! The recovery/migration use context (keys 0..5). `record_hash`
//! is an OPAQUE 32-byte input (see REPIN DISCIPLINE in the file header).
struct UseContext {
    uint64_t action{0};                            //!< key 0, 0 recovery / 1 migration
    std::array<unsigned char, 32> record_hash{};   //!< key 1, 32-byte bstr (opaque)
    std::array<unsigned char, 32> asset_hash{};    //!< key 2, 32-byte bstr
    std::vector<unsigned char> destination{};      //!< key 3, bstr
    std::array<unsigned char, 32> nonce{};         //!< key 4, 32-byte bstr
    std::vector<unsigned char> policy_id{};        //!< key 5, bstr
};

//! Validate a use_context against the QD4 record format: action in {0,1}; record_hash,
//! asset_hash and nonce exactly 32 bytes (structurally guaranteed by the array
//! members, re-asserted here); destination and policy_id non-empty. Returns true
//! iff the context is well-formed. A divergent implementation that accepts a
//! malformed use_context (bad action, empty destination/policy) differs here.
bool ValidateUseContext(const UseContext& u);

//! deterministic_cbor(use_context).
std::vector<unsigned char> EncodeUseContext(const UseContext& u);

//! use_authorization_message = TH("QD4/v1/use-authorization", deterministic_cbor(use_context)).
std::array<unsigned char, 32> ComputeUseAuthorizationMessage(const UseContext& u);

} // namespace QSAVE::seedproof::qd4recon

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_QD4_RECONSTRUCT_H
