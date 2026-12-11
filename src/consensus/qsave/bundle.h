// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: canonical bundle / carrier data structures and consensus hash helpers.
// Maps the QSAVE protocol specification Technical Implementation Appendix structures (Claim, Bundle,
// Binding Header, Transport Header, Proof Descriptor, Spend Chunk, Carrier
// Header) onto C++ types over Bitcoin Core's serialization framework.
//
// Canonical encoding (the QSAVE protocol specification, "Canonical Hash And Encoding Profile"):
//   - unsigned integers: little-endian fixed-width
//   - vectors / byte strings: CompactSize length prefix + canonical elements
// These match Bitcoin's serializer, so SERIALIZE_METHODS over READWRITE is the
// canonical encoding. ReadCompactSize's built-in minimality check rejects
// non-canonical length prefixes.
//
// Hash helpers use the EXACT QSAVE protocol specification tag strings. Per the QSAVE protocol specification:
//   TaggedHash(tag, x) == Bitcoin TaggedHash(tag) then GetSHA256()
//   bare Hash(x)       == GetSHA256()  (single SHA256)
//   Hash256(x)         == GetHash()    (double SHA256)

#ifndef BITCOIN_CONSENSUS_QSAVE_BUNDLE_H
#define BITCOIN_CONSENSUS_QSAVE_BUNDLE_H

#include <primitives/transaction.h> // COutPoint
#include <serialize.h>
#include <uint256.h>

#include <cstdint>
#include <ios> // QSAVE: std::ios_base::failure for non-canonical-encoding rejection
#include <vector>

namespace QSAVE {

// =====================================================================
// Enumerations (the QSAVE protocol specification appendix)
// =====================================================================

//! Direct authorization mode for rooting the QSAVE second-factor proof.
//! Serialized as a single byte. Values are part of consensus public inputs.
//!
//! QSAVE: values 0 (HD_WALLET_ROOT)
//! and 1 (ACCOUNT_ROOT) are RESERVED wire values in v1 — no pinned v1 verifier
//! proves them, and the StartupCheckQSAVEProfile capability + freeze guards
//! fail closed on any profile that declares a mode its pinned verifiers cannot
//! prove. They are the designated v2 unfreeze path: a successor
//! proof_system_id/verifier_id whose verifier proves the root-derivation
//! relation auto-unfreezes the key-path freeze classes through the existing
//! Script Type Authorization Table routing (verify.cpp) plus the mandatory
//! declaration-shrink (stale-direction guard). The numeric values NEVER change
//! and are never reused. UNKNOWN_STANDARD / UNKNOWN_NONSTANDARD prevouts are
//! explicitly NOT v2-unfreezable through these modes: the authorization table
//! maps no mode to them, so unfreezing them would additionally require a table
//! extension in a successor profile, not just a new verifier.
enum class AuthMode : uint8_t {
    HD_WALLET_ROOT = 0,
    ACCOUNT_ROOT = 1,
    SCRIPT_POLICY_ROOT = 2,
};

//! Proof aggregation mode (the QSAVE protocol specification, "Proof Aggregation"). Serialized as a byte.
enum class AggregationMode : uint8_t {
    PER_TRANSACTION = 0,
    PER_AUTH_GROUP = 1,
};

//! Classification of the spent output's scriptPubKey (the QSAVE protocol specification, "Prevout Script Type
//! Enumeration", values 0..12). Serialized as a single byte.
enum class PrevoutScriptType : uint8_t {
    P2PK = 0,
    P2PKH = 1,
    P2SH_LEGACY_SCRIPT = 2,
    P2WPKH = 3,
    P2WSH = 4,
    P2TR = 5,
    BARE_MULTISIG = 6,
    BARE_SCRIPT = 7,
    PROVABLY_UNSPENDABLE = 8,
    UNKNOWN_STANDARD = 9,
    UNKNOWN_NONSTANDARD = 10,
    P2SH_P2WPKH = 11,
    P2SH_P2WSH = 12,
};

//! Role of a single spend-carrier chunk (the QSAVE protocol specification Transport Header / Spend Chunk).
//! Serialized as a single byte; other values are invalid.
enum class ChunkRole : uint8_t {
    BINDING_DATA = 1,
    PROOF_PAYLOAD = 2,
};

// =====================================================================
// Claim (the QSAVE protocol specification, "Claim")
// =====================================================================

// QSAVE: the script-matching public inputs the second-factor proof asserts for a
// script-revealing claim (the QSAVE protocol specification, "Script Matching Public Inputs"). The QSAVE protocol specification keeps these
// committed inside the proof via script_matching_public_inputs_hash; this v1
// implementation carries them ON THE WIRE in the claim (presence-gated for
// script-revealing types only) AND folds them into proof_public_inputs_hash,
// which the aggregate STARK binds to. That makes the wire-asserted values
// tamper-evident: changing any of them changes proof_public_inputs_hash and the
// STARK rejects. The witness cross-check (the QSAVE protocol specification, "Witness Cross-Check For
// Script-Path Claims") then compares these asserted values against
// what the LIVE scriptSig/witness reveals.
struct ScriptMatchingAssertion {
    bool present{false};            //!< true for a script-revealing claim (serialized as a presence byte)
    uint256 script_hash;            //!< asserted script_hash (HASH160/SHA256/bare-tagged/taproot_leaf_hash per type)
    // P2TR + SCRIPT_POLICY_ROOT script-path extras (the QSAVE protocol specification, "P2TR (SCRIPT_POLICY_ROOT, script-path only)"):
    uint256 merkle_root;            //!< BIP341 merkle root the leaf must prove into
    std::vector<unsigned char> internal_key;     //!< 32-byte x-only internal key
    std::vector<unsigned char> output_key;        //!< 32-byte x-only spent output key (taproot program)
    std::vector<unsigned char> taproot_leaf_script; //!< canonical leaf script bytes
    uint8_t taproot_leaf_version{0};               //!< BIP341 leaf version (masked, e.g. 0xc0)

    // QSAVE: canonical wire encoding. A leading presence byte (0/1); when present,
    // the script_hash plus the P2TR-script-path extras follow. Absent (key-path /
    // non-script-revealing) claims serialize a single 0 byte, keeping them compact.
    SERIALIZE_METHODS(ScriptMatchingAssertion, obj)
    {
        uint8_t present_byte = obj.present ? 1 : 0;
        READWRITE(present_byte);
        // QSAVE: canonical encoding — the presence byte MUST be exactly 0 or 1.
        // Any other value would deserialize to the same logical claim as 1 and so
        // would NOT be uniquely committed by claims_root -> proof_public_inputs_hash
        // -> the STARK binding (consensus malleability). Reject non-canonical bytes
        // on read so a wire claim with presence 2/255 fails bundle parsing.
        SER_READ(obj, if (present_byte > 1) throw std::ios_base::failure("QSAVE: non-canonical ScriptMatchingAssertion presence byte"));
        SER_READ(obj, obj.present = (present_byte == 1));
        if (present_byte == 1) {
            READWRITE(obj.script_hash, obj.merkle_root, obj.internal_key, obj.output_key,
                      obj.taproot_leaf_script, obj.taproot_leaf_version);
        }
    }
};

struct QSAVEClaim {
    uint32_t input_index{0};
    COutPoint prevout;
    PrevoutScriptType prevout_script_type{PrevoutScriptType::UNKNOWN_NONSTANDARD};
    AuthMode auth_mode{AuthMode::HD_WALLET_ROOT};
    uint256 commitment_id;
    uint256 policy_id;
    uint32_t proof_descriptor_index{0};
    uint32_t aggregate_claim_index{0};
    uint256 claim_metadata_hash;

    // QSAVE: asserted script-matching public inputs, carried ON THE WIRE (v1
    // format extension) and folded into proof_public_inputs_hash / claims_root, so
    // they are tamper-evident through the aggregate STARK binding. Populated by the
    // wallet for script-revealing claims; a single presence byte for the common
    // key-path case. Consumed by ValidateScriptWitnessCrossCheck.
    ScriptMatchingAssertion script_matching;

    SERIALIZE_METHODS(QSAVEClaim, obj)
    {
        // prevout_script_type / auth_mode serialized as their underlying byte.
        uint8_t script_type_byte = static_cast<uint8_t>(obj.prevout_script_type);
        uint8_t auth_mode_byte = static_cast<uint8_t>(obj.auth_mode);
        READWRITE(obj.input_index, obj.prevout, script_type_byte, auth_mode_byte,
                  obj.commitment_id, obj.policy_id, obj.proof_descriptor_index,
                  obj.aggregate_claim_index, obj.claim_metadata_hash,
                  obj.script_matching); // QSAVE: v1 wire-carried script-matching public inputs
        SER_READ(obj, obj.prevout_script_type = static_cast<PrevoutScriptType>(script_type_byte));
        SER_READ(obj, obj.auth_mode = static_cast<AuthMode>(auth_mode_byte));
    }
};

// =====================================================================
// Binding Header (the QSAVE protocol specification, "Binding Header")
// =====================================================================

struct QSAVEBindingHeader {
    uint256 claims_root;            //!< TaggedHash("QSAVE/v1/binding-claims-root", claims)
    uint256 proof_descriptor_root;  //!< TaggedHash("QSAVE/v1/proof-descriptor-root", descriptors)
    uint256 metadata_hash;          //!< TaggedHash("QSAVE/v1/bundle-metadata", metadata)
    uint32_t binding_flags{0};      //!< must be 0 in v1

    SERIALIZE_METHODS(QSAVEBindingHeader, obj)
    {
        READWRITE(obj.claims_root, obj.proof_descriptor_root, obj.metadata_hash, obj.binding_flags);
    }
};

// =====================================================================
// Transport Header (the QSAVE protocol specification, "Transport Header")
// =====================================================================

struct QSAVETransportHeader {
    uint256 binding_header_hash;
    uint16_t proof_payload_count{0};
    uint256 expected_proof_payload_lengths_hash;
    uint16_t carrier_chunk_count{0};
    uint256 carrier_chunk_layout_hash;

    SERIALIZE_METHODS(QSAVETransportHeader, obj)
    {
        READWRITE(obj.binding_header_hash, obj.proof_payload_count,
                  obj.expected_proof_payload_lengths_hash, obj.carrier_chunk_count,
                  obj.carrier_chunk_layout_hash);
    }
};

// =====================================================================
// Proof Descriptor (the QSAVE protocol specification, "Proof Descriptor")
// =====================================================================

struct QSAVEProofDescriptor {
    uint32_t proof_payload_index{0};
    AggregationMode aggregation_mode{AggregationMode::PER_TRANSACTION};
    uint32_t first_claim_index{0};
    uint32_t claim_count{0};
    uint256 claims_root;                 //!< descriptor-scoped (the QSAVE protocol specification, "Proof Public Inputs Hash")
    uint256 qsave_messages_root;         //!< descriptor-scoped
    uint256 proof_public_inputs_hash;
    uint256 verifier_id;
    uint256 proof_shape_id;

    SERIALIZE_METHODS(QSAVEProofDescriptor, obj)
    {
        uint8_t aggregation_mode_byte = static_cast<uint8_t>(obj.aggregation_mode);
        READWRITE(obj.proof_payload_index, aggregation_mode_byte, obj.first_claim_index,
                  obj.claim_count, obj.claims_root, obj.qsave_messages_root,
                  obj.proof_public_inputs_hash, obj.verifier_id, obj.proof_shape_id);
        SER_READ(obj, obj.aggregation_mode = static_cast<AggregationMode>(aggregation_mode_byte));
    }
};

// =====================================================================
// Bundle (the QSAVE protocol specification, "Bundle")
// =====================================================================

struct QSAVEBundle {
    uint16_t version{1};
    uint16_t proof_system_id{0};
    uint256 activation_id;
    AggregationMode aggregation_mode{AggregationMode::PER_TRANSACTION};
    QSAVEBindingHeader binding_header;
    QSAVETransportHeader transport_header;
    std::vector<QSAVEClaim> claims;
    std::vector<QSAVEProofDescriptor> proof_descriptors;
    std::vector<std::vector<unsigned char>> proofs; //!< one proof_bytes blob per proof payload
    std::vector<unsigned char> metadata;            //!< must be empty in v1

    // WARNING: this is NOT the consensus on-wire bundle format. The
    // canonical encoding is split across the carrier's binding_data || proof_payload
    // regions (transport_header is committed via the carrier headers, proofs live in
    // the PROOF_PAYLOAD region) and is parsed field-by-field in
    // ParseCanonicalQSAVEBundle (carrier.cpp) — it never calls this method. This
    // flat single-stream encoding exists ONLY so the bundle fuzz harness
    // (test/fuzz/qsave_bundle.cpp) can round-trip a QSAVEBundle struct. Do not use
    // it to (de)serialize a bundle on any consensus/production path.
    SERIALIZE_METHODS(QSAVEBundle, obj)
    {
        uint8_t aggregation_mode_byte = static_cast<uint8_t>(obj.aggregation_mode);
        READWRITE(obj.version, obj.proof_system_id, obj.activation_id, aggregation_mode_byte,
                  obj.binding_header, obj.transport_header, obj.claims, obj.proof_descriptors,
                  obj.proofs, obj.metadata);
        SER_READ(obj, obj.aggregation_mode = static_cast<AggregationMode>(aggregation_mode_byte));
    }
};

// =====================================================================
// Spend Chunk (the QSAVE protocol specification, "Spend Chunk")
// =====================================================================
// One OP_RETURN spend-carrier output's payload framing. `magic` is the leading
// 16 bytes of QSAVE_SPEND_MAGIC (see carrier.h); the type stores the verified
// magic for completeness but the framing on the wire is the OP_RETURN push.

struct qsave_spend_chunk {
    std::vector<unsigned char> magic; //!< QSAVE_SPEND_MAGIC_BYTES (16) bytes
    uint16_t version{1};
    uint256 logical_bundle_id;
    uint16_t chunk_index{0};
    uint16_t chunk_count{0};
    ChunkRole chunk_role{ChunkRole::BINDING_DATA};
    uint256 binding_header_hash;
    uint256 transport_header_hash;
    uint32_t chunk_payload_length{0};
    std::vector<unsigned char> chunk_payload;

    SERIALIZE_METHODS(qsave_spend_chunk, obj)
    {
        uint8_t chunk_role_byte = static_cast<uint8_t>(obj.chunk_role);
        READWRITE(obj.magic, obj.version, obj.logical_bundle_id, obj.chunk_index,
                  obj.chunk_count, chunk_role_byte, obj.binding_header_hash,
                  obj.transport_header_hash, obj.chunk_payload_length, obj.chunk_payload);
        SER_READ(obj, obj.chunk_role = static_cast<ChunkRole>(chunk_role_byte));
    }
};

// =====================================================================
// Carrier Header (the QSAVE protocol specification, "Carrier Header")
// =====================================================================
// The per-carrier header that the normalized transaction view substitutes for
// each QSAVE spend-carrier output's scriptPubKey (the QSAVE protocol specification, "Normalized Transaction
// View" / hash_qsave_carrier_headers).

struct qsave_carrier_header {
    std::vector<unsigned char> magic; //!< QSAVE_SPEND_MAGIC_BYTES (16) bytes
    uint16_t version{1};
    uint16_t proof_system_id{0};
    uint256 activation_id;
    uint256 binding_header_hash;  //!< TaggedHash("QSAVE/v1/binding-header", QSAVEBindingHeader)
    uint256 transport_header_hash; //!< TaggedHash("QSAVE/v1/transport-header", QSAVETransportHeader)

    SERIALIZE_METHODS(qsave_carrier_header, obj)
    {
        READWRITE(obj.magic, obj.version, obj.proof_system_id, obj.activation_id,
                  obj.binding_header_hash, obj.transport_header_hash);
    }
};

// =====================================================================
// Consensus hash helpers (the QSAVE protocol specification appendix). Each uses the EXACT QSAVE protocol specification tag string.
// =====================================================================

//! TaggedHash("QSAVE/v1/binding-header", canonical_encode(header)).
uint256 BindingHeaderHash(const QSAVEBindingHeader& header);

//! TaggedHash("QSAVE/v1/transport-header", canonical_encode(header)).
uint256 TransportHeaderHash(const QSAVETransportHeader& header);

//! TaggedHash("QSAVE/v1/binding-claims-root", canonical_encode(claims)).
//! Covers the FULL bundle.claims sequence (binding-header scope), distinct from
//! the descriptor-scoped claims_root below.
uint256 BindingClaimsRoot(const std::vector<QSAVEClaim>& claims);

//! TaggedHash("QSAVE/v1/proof-descriptor-root", canonical_encode(descriptors)).
uint256 ProofDescriptorRoot(const std::vector<QSAVEProofDescriptor>& descriptors);

//! TaggedHash("QSAVE/v1/bundle-metadata", canonical_encode(metadata)).
uint256 BundleMetadataHash(const std::vector<unsigned char>& metadata);

//! TaggedHash("QSAVE/v1/claims-root", canonical_encode(claims subrange)).
//! Descriptor-scoped; pass the claim subrange for the descriptor's range.
uint256 ClaimsRoot(const std::vector<QSAVEClaim>& claims_subrange);

// QSAVE: TaggedHash("QSAVE/v1/qsave-messages-root", canonical_encode(messages
// QSAVE: subrange)). Descriptor-scoped per the QSAVE protocol specification, "Proof Public Inputs Hash"
// QSAVE:: the caller supplies the per-claim qsave_message values
// QSAVE: for the descriptor's contiguous [first_claim_index,
// QSAVE: first_claim_index+claim_count) range, in bundle.claims order.
uint256 QsaveMessagesRoot(const std::vector<uint256>& messages_subrange); // QSAVE

// QSAVE: TaggedHash("QSAVE/v1/direct-authorization-public-inputs-root",
// QSAVE: canonical_encode([direct_authorization_public_inputs_for_claim_i ...]))
// QSAVE: per the QSAVE protocol specification, "Proof Public Inputs Hash".
// QSAVE: v1 DIRECT-STARK treats the canonical claim subrange, including the
// QSAVE: script_matching extension, as the descriptor-scoped direct public input
// QSAVE: surface. Capsule-based proof families can supply a different root in a
// QSAVE: future profile without changing this v1 direct-family helper.
uint256 DirectAuthorizationPublicInputsRoot(const std::vector<QSAVEClaim>& claims_subrange); // QSAVE

// QSAVE: TaggedHash("QSAVE/v1/proof-public-inputs", network_id || activation_id
// QSAVE: || proof_system_id || verifier_id || proof_shape_id || aggregation_mode
// QSAVE: || first_claim_index || claim_count || claims_root ||
// QSAVE: qsave_messages_root || authorization_proofs_root ||
// QSAVE: direct_authorization_public_inputs_root) per the QSAVE protocol specification, "Proof Public Inputs
// QSAVE: Hash". claims_root must be the descriptor-scoped
// QSAVE: ClaimsRoot() output; qsave_messages_root the QsaveMessagesRoot() output
// QSAVE: for the same range. authorization_proofs_root is supplied by the active
// QSAVE: proof family; v1 direct-STARK uses DirectStarkAuthorizationProofsRoot().
uint256 ProofPublicInputsHash(const uint256& network_id, const uint256& activation_id,
                              uint16_t proof_system_id, const uint256& verifier_id,
                              const uint256& proof_shape_id, AggregationMode aggregation_mode,
                              uint32_t first_claim_index, uint32_t claim_count,
                              const uint256& claims_root, const uint256& qsave_messages_root,
                              const uint256& authorization_proofs_root,
                              const uint256& direct_authorization_public_inputs_root); // QSAVE

// QSAVE: TaggedHash("QSAVE/v1/claim-metadata-empty", empty bytes). The single
// QSAVE: value every v1 QSAVEClaim.claim_metadata_hash must equal (the QSAVE protocol specification:
// QSAVE: non-empty per-claim metadata is invalid in v1). Computed
// QSAVE: once (function-local static) so consensus can compare against it.
const uint256& EmptyClaimMetadataHash(); // QSAVE

//! QSAVE: the fixed authorization_proofs_root for the v1 direct-STARK family
//! (empty authorization-proofs list; the aggregate STARK is the sole
//! authorization artifact). Folded into ProofPublicInputsHash. See bundle.cpp.
const uint256& DirectStarkAuthorizationProofsRoot(); // QSAVE

//! TaggedHash("QSAVE/v1/logical-bundle", version || proof_system_id ||
//!   activation_id || binding_header_hash || transport_header_hash).
uint256 LogicalBundleId(uint16_t version, uint16_t proof_system_id,
                        const uint256& activation_id,
                        const uint256& binding_header_hash,
                        const uint256& transport_header_hash);

//! TaggedHash("QSAVE/v1/auth-group", proof_system_id || auth_mode || policy_id ||
//!   verifier_id || proof_shape_id || aggregation_domain).
//! Two claims share an auth group iff this key matches (the QSAVE protocol specification, "Auth Group Key").
uint256 AuthGroupKey(uint16_t proof_system_id, AuthMode auth_mode,
                     const uint256& policy_id, const uint256& verifier_id,
                     const uint256& proof_shape_id, const uint256& aggregation_domain);

//! TaggedHash("QSAVE/v1/consensus-domain", network_id || activation_id ||
//!   canonical_encoding_id || carrier_format_id || cost_table_id).
uint256 ConsensusDomain(const uint256& network_id, const uint256& activation_id,
                        const uint256& canonical_encoding_id,
                        const uint256& carrier_format_id, const uint256& cost_table_id);

//! TaggedHash("QSAVE/v1/aggregation-domain", network_id || activation_id ||
//!   proof_system_id || verifier_id || proof_shape_id || aggregation_mode).
uint256 AggregationDomain(const uint256& network_id, const uint256& activation_id,
                          uint16_t proof_system_id, const uint256& verifier_id,
                          const uint256& proof_shape_id, AggregationMode aggregation_mode);

//! TaggedHash("QSAVE/v1/activation-id", network_id || deployment_name ||
//!   deployment_start || deployment_timeout || qsave_optional_spend_height ||
//!   qsave_mandatory_height || proof_system_id || carrier_format_id ||
//!   cost_table_id).
uint256 ActivationId(const uint256& network_id, const std::string& deployment_name,
                     int64_t deployment_start, int64_t deployment_timeout,
                     int32_t qsave_optional_spend_height, int32_t qsave_mandatory_height,
                     uint16_t proof_system_id, const uint256& carrier_format_id,
                     const uint256& cost_table_id);

//! leading_16_bytes(TaggedHash("QSAVE/v1/spend-magic", network_id ||
//!   activation_id || carrier_format_id)). Returns QSAVE_SPEND_MAGIC_BYTES bytes.
std::vector<unsigned char> ComputeSpendMagic(const uint256& network_id,
                                             const uint256& activation_id,
                                             const uint256& carrier_format_id);

} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_BUNDLE_H
