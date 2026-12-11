// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: consensus hash helpers for the canonical bundle / carrier structures
// (the QSAVE protocol specification Technical Implementation Appendix). The wire structures themselves are
// header-inline via SERIALIZE_METHODS in bundle.h, so this translation unit only
// implements the hash helpers. Every helper uses the EXACT QSAVE protocol specification tag string and
// the EXACT QSAVE protocol specification concatenation order.
//
// The QSAVE protocol specification, "Canonical Hash And Encoding Profile":
//   TaggedHash(tag, x) == SHA256(SHA256(tag) || SHA256(tag) || canonical_encode(x))
// Bitcoin Core's TaggedHash(tag) primes a HashWriter with SHA256(tag) twice, and
// HashWriter::GetSHA256() finalizes a single SHA256 — byte-identical to the QSAVE protocol specification.
//
// Canonical encoding mapping onto Bitcoin Core's serializer:
//   - unsigned ints: little-endian fixed-width (ser_writedata16/32/64). uint16
//     fields emit LE16, uint32 LE32, int64/int32 LE64/LE32.
//   - enum fields (AuthMode / AggregationMode): a single byte (their underlying
//     uint8_t), matching the struct serializers and the QSAVE protocol specification single-byte enums.
//   - uint256: 32 raw bytes, no length prefix (concat semantics).
//   - std::string: CompactSize length + raw bytes (the QSAVE protocol specification byte-string encoding).
//   - std::vector<T>: CompactSize length + canonical element encoding
//     (the QSAVE protocol specification vector encoding); used for the *_root helpers' canonical_encode([...]).

#include <consensus/qsave/bundle.h>

#include <consensus/qsave/carrier.h> // QSAVE_SPEND_MAGIC_BYTES
#include <hash.h>
#include <uint256.h>

#include <cstdint>
#include <string>
#include <vector>

namespace QSAVE {

// =====================================================================
// Header hashes
// =====================================================================

uint256 BindingHeaderHash(const QSAVEBindingHeader& header)
{
    // TaggedHash("QSAVE/v1/binding-header", canonical_encode(header)).
    HashWriter h{TaggedHash("QSAVE/v1/binding-header")};
    h << header;
    return h.GetSHA256();
}

uint256 TransportHeaderHash(const QSAVETransportHeader& header)
{
    // TaggedHash("QSAVE/v1/transport-header", canonical_encode(header)).
    HashWriter h{TaggedHash("QSAVE/v1/transport-header")};
    h << header;
    return h.GetSHA256();
}

// =====================================================================
// Binding-header-scope roots (cover the FULL bundle sequences)
// =====================================================================

uint256 BindingClaimsRoot(const std::vector<QSAVEClaim>& claims)
{
    // TaggedHash("QSAVE/v1/binding-claims-root", canonical_encode(bundle.claims)).
    // Covers the full ordered bundle.claims sequence (binding-header scope),
    // distinct from the descriptor-scoped ClaimsRoot below.
    HashWriter h{TaggedHash("QSAVE/v1/binding-claims-root")};
    h << claims;
    return h.GetSHA256();
}

uint256 ProofDescriptorRoot(const std::vector<QSAVEProofDescriptor>& descriptors)
{
    // TaggedHash("QSAVE/v1/proof-descriptor-root", canonical_encode(bundle.proof_descriptors)).
    HashWriter h{TaggedHash("QSAVE/v1/proof-descriptor-root")};
    h << descriptors;
    return h.GetSHA256();
}

uint256 BundleMetadataHash(const std::vector<unsigned char>& metadata)
{
    // TaggedHash("QSAVE/v1/bundle-metadata", canonical_encode(bundle.metadata)).
    // In v1 bundle.metadata must be empty; canonical_encode(empty bytes) is the
    // single CompactSize(0) byte, exactly what the serializer emits.
    HashWriter h{TaggedHash("QSAVE/v1/bundle-metadata")};
    h << metadata;
    return h.GetSHA256();
}

// =====================================================================
// Descriptor-scoped claims root
// =====================================================================

uint256 ClaimsRoot(const std::vector<QSAVEClaim>& claims_subrange)
{
    // TaggedHash("QSAVE/v1/claims-root", canonical_encode([QSAVEClaim_i for the
    // descriptor's contiguous [first_claim_index, first_claim_index+claim_count)
    // range])). The caller supplies the already-sliced subrange.
    HashWriter h{TaggedHash("QSAVE/v1/claims-root")};
    h << claims_subrange;
    return h.GetSHA256();
}

uint256 QsaveMessagesRoot(const std::vector<uint256>& messages_subrange) // QSAVE
{
    // QSAVE: TaggedHash("QSAVE/v1/qsave-messages-root", canonical_encode([
    // QSAVE:   qsave_message_i for i in [first_claim_index,
    // QSAVE:   first_claim_index + claim_count)])) per the QSAVE protocol specification. Each
    // QSAVE: qsave_message is a uint256 (32 raw bytes); the std::vector serializer
    // QSAVE: emits CompactSize(count) + element bytes, the QSAVE protocol specification vector encoding.
    HashWriter h{TaggedHash("QSAVE/v1/qsave-messages-root")}; // QSAVE
    h << messages_subrange; // QSAVE
    return h.GetSHA256(); // QSAVE
}

uint256 DirectAuthorizationPublicInputsRoot(const std::vector<QSAVEClaim>& claims_subrange) // QSAVE
{
    // QSAVE: TaggedHash("QSAVE/v1/direct-authorization-public-inputs-root",
    // QSAVE:   canonical_encode([direct_authorization_public_inputs_for_claim_i
    // QSAVE:   for i in [first_claim_index, first_claim_index + claim_count)]))
    // QSAVE: per the QSAVE protocol specification.
    // QSAVE:
    // QSAVE: v1 direct-STARK encoding. The QSAVE protocol specification, "Direct Authorization Public Inputs"
    // lists auth-mode-selected per-claim public inputs; the
    // signer-capsule / private-witness members (qsave_public_commitment,
    // signer_authorization_*, per-mode blinding commitments, ...) are by design
    // never serialized into the tx because in the v1 DIRECT-STARK
    // family the aggregate STARK *is* the authorization — there is no separate
    // signer-authorization proof to commit. The consensus-visible per-claim public
    // inputs are therefore the canonically-encoded QSAVEClaim, which now INCLUDES
    // the wire-carried script_matching public inputs (script_hash + P2TR leaf/
    // merkle/key data) added in the v1 format extension. Hashing the claim
    // subrange thus binds exactly the consensus-checkable per-claim public inputs;
    // a tamper of any of them changes this root -> proof_public_inputs_hash ->
    // the aggregate STARK rejects. (Other second-factor families would
    // extend this with their capsule roots; not in v1 scope.)
    HashWriter h{TaggedHash("QSAVE/v1/direct-authorization-public-inputs-root")}; // QSAVE
    h << claims_subrange; // QSAVE
    return h.GetSHA256(); // QSAVE
}

const uint256& DirectStarkAuthorizationProofsRoot() // QSAVE
{
    // QSAVE: The QSAVE protocol specification proof_public_inputs_hash folds an authorization_proofs_root
    // (the QSAVE protocol specification: TaggedHash("QSAVE/v1/authorization-proofs-root",
    // canonical_encode(authorization_proofs))). In the v1 DIRECT-STARK family
    // there are NO separate per-claim signer-authorization proofs (the aggregate
    // STARK is the sole authorization artifact), so authorization_proofs is the
    // empty list and this root is a fixed domain-separated sentinel. Computed once
    // and cached. DESIGN NOTE: this is the v1 direct-family choice; a profile that
    // selects a capsule-based second-factor family must supply a real
    // authorization_proofs_root instead.
    static const uint256 value = []() { // QSAVE
        HashWriter h{TaggedHash("QSAVE/v1/authorization-proofs-root")}; // QSAVE
        std::vector<unsigned char> empty; // QSAVE: canonical_encode([]) = CompactSize(0)
        h << empty; // QSAVE
        return h.GetSHA256(); // QSAVE
    }(); // QSAVE
    return value; // QSAVE
}

uint256 ProofPublicInputsHash(const uint256& network_id, const uint256& activation_id, // QSAVE
                              uint16_t proof_system_id, const uint256& verifier_id, // QSAVE
                              const uint256& proof_shape_id, AggregationMode aggregation_mode, // QSAVE
                              uint32_t first_claim_index, uint32_t claim_count, // QSAVE
                              const uint256& claims_root, const uint256& qsave_messages_root, // QSAVE
                              const uint256& authorization_proofs_root, // QSAVE
                              const uint256& direct_authorization_public_inputs_root) // QSAVE
{
    // QSAVE: proof_public_inputs_hash = TaggedHash("QSAVE/v1/proof-public-inputs",
    // QSAVE:   network_id || activation_id || proof_system_id || verifier_id ||
    // QSAVE:   proof_shape_id || aggregation_mode || first_claim_index ||
    // QSAVE:   claim_count || claims_root || qsave_messages_root ||
    // QSAVE:   authorization_proofs_root || direct_authorization_public_inputs_root)
    // QSAVE: per the QSAVE protocol specification. Field widths follow the QSAVE protocol specification canonical profile:
    // QSAVE: uint256 = 32 raw bytes, proof_system_id = LE16, aggregation_mode =
    // QSAVE: single byte (its underlying uint8_t), first_claim_index/claim_count
    // QSAVE: = LE32. claims_root must be ClaimsRoot() over the descriptor's claim
    // QSAVE: range; qsave_messages_root must be QsaveMessagesRoot() over the same
    // QSAVE: range. authorization_proofs_root is a signer-capsule value the caller must supply.
    HashWriter h{TaggedHash("QSAVE/v1/proof-public-inputs")}; // QSAVE
    h << network_id // QSAVE
      << activation_id // QSAVE
      << proof_system_id // QSAVE: LE16
      << verifier_id // QSAVE
      << proof_shape_id // QSAVE
      << static_cast<uint8_t>(aggregation_mode) // QSAVE: single byte
      << first_claim_index // QSAVE: LE32
      << claim_count // QSAVE: LE32
      << claims_root // QSAVE
      << qsave_messages_root // QSAVE
      << authorization_proofs_root // QSAVE
      << direct_authorization_public_inputs_root; // QSAVE
    return h.GetSHA256(); // QSAVE
}

const uint256& EmptyClaimMetadataHash() // QSAVE
{
    // QSAVE: TaggedHash("QSAVE/v1/claim-metadata-empty", empty bytes) — the only
    // QSAVE: valid v1 claim_metadata_hash. Computed once and
    // QSAVE: cached so consensus can compare each claim's field against it.
    static const uint256 value = []() { // QSAVE
        HashWriter h{TaggedHash("QSAVE/v1/claim-metadata-empty")}; // QSAVE
        // QSAVE: empty bytes: nothing is absorbed beyond the tag priming, so the
        // QSAVE: digest is SHA256(SHA256(tag)||SHA256(tag)).
        return h.GetSHA256(); // QSAVE
    }(); // QSAVE
    return value; // QSAVE
}

// =====================================================================
// Identity / domain hashes (field concatenation, not struct encoding)
// =====================================================================

uint256 LogicalBundleId(uint16_t version, uint16_t proof_system_id,
                        const uint256& activation_id,
                        const uint256& binding_header_hash,
                        const uint256& transport_header_hash)
{
    // TaggedHash("QSAVE/v1/logical-bundle",
    //   version || proof_system_id || activation_id ||
    //   binding_header_hash || transport_header_hash).
    HashWriter h{TaggedHash("QSAVE/v1/logical-bundle")};
    h << version             // LE16
      << proof_system_id     // LE16
      << activation_id       // 32 raw bytes
      << binding_header_hash
      << transport_header_hash;
    return h.GetSHA256();
}

uint256 AuthGroupKey(uint16_t proof_system_id, AuthMode auth_mode,
                     const uint256& policy_id, const uint256& verifier_id,
                     const uint256& proof_shape_id, const uint256& aggregation_domain)
{
    // TaggedHash("QSAVE/v1/auth-group",
    //   proof_system_id || auth_mode || policy_id ||
    //   verifier_id || proof_shape_id || aggregation_domain).
    HashWriter h{TaggedHash("QSAVE/v1/auth-group")};
    h << proof_system_id                              // LE16
      << static_cast<uint8_t>(auth_mode)             // single byte
      << policy_id
      << verifier_id
      << proof_shape_id
      << aggregation_domain;
    return h.GetSHA256();
}

uint256 ConsensusDomain(const uint256& network_id, const uint256& activation_id,
                        const uint256& canonical_encoding_id,
                        const uint256& carrier_format_id, const uint256& cost_table_id)
{
    // TaggedHash("QSAVE/v1/consensus-domain",
    //   network_id || activation_id || canonical_encoding_id ||
    //   carrier_format_id || cost_table_id).
    HashWriter h{TaggedHash("QSAVE/v1/consensus-domain")};
    h << network_id
      << activation_id
      << canonical_encoding_id
      << carrier_format_id
      << cost_table_id;
    return h.GetSHA256();
}

uint256 AggregationDomain(const uint256& network_id, const uint256& activation_id,
                          uint16_t proof_system_id, const uint256& verifier_id,
                          const uint256& proof_shape_id, AggregationMode aggregation_mode)
{
    // TaggedHash("QSAVE/v1/aggregation-domain",
    //   network_id || activation_id || proof_system_id ||
    //   verifier_id || proof_shape_id || aggregation_mode).
    HashWriter h{TaggedHash("QSAVE/v1/aggregation-domain")};
    h << network_id
      << activation_id
      << proof_system_id                                  // LE16
      << verifier_id
      << proof_shape_id
      << static_cast<uint8_t>(aggregation_mode);          // single byte
    return h.GetSHA256();
}

uint256 ActivationId(const uint256& network_id, const std::string& deployment_name,
                     int64_t deployment_start, int64_t deployment_timeout,
                     int32_t qsave_optional_spend_height, int32_t qsave_mandatory_height,
                     uint16_t proof_system_id, const uint256& carrier_format_id,
                     const uint256& cost_table_id)
{
    // TaggedHash("QSAVE/v1/activation-id",
    //   network_id || deployment_name || deployment_start || deployment_timeout ||
    //   qsave_optional_spend_height || qsave_mandatory_height || proof_system_id ||
    //   carrier_format_id || cost_table_id).
    HashWriter h{TaggedHash("QSAVE/v1/activation-id")};
    h << network_id
      << deployment_name                  // CompactSize len + raw bytes
      << deployment_start                 // LE64
      << deployment_timeout               // LE64
      << qsave_optional_spend_height      // LE32
      << qsave_mandatory_height           // LE32
      << proof_system_id                  // LE16
      << carrier_format_id
      << cost_table_id;
    return h.GetSHA256();
}

std::vector<unsigned char> ComputeSpendMagic(const uint256& network_id,
                                             const uint256& activation_id,
                                             const uint256& carrier_format_id)
{
    // QSAVE_SPEND_MAGIC = leading_16_bytes(TaggedHash("QSAVE/v1/spend-magic",
    //   network_id || activation_id || carrier_format_id)).
    HashWriter h{TaggedHash("QSAVE/v1/spend-magic")};
    h << network_id
      << activation_id
      << carrier_format_id;
    const uint256 full = h.GetSHA256();
    return std::vector<unsigned char>(full.begin(), full.begin() + QSAVE_SPEND_MAGIC_BYTES);
}

} // namespace QSAVE
