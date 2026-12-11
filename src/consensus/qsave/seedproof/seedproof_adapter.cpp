// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE seed-derivation second factor: the IQSAVEVerifier adapter of the
// unified seed proof. See seedproof_adapter.h.

#include <consensus/qsave/seedproof/seedproof_adapter.h>

#include <consensus/qsave/profile.h>
#include <consensus/qsave/seedproof/statement.h>
#include <consensus/qsave/seedproof/unified_seed_stark.h>
#include <consensus/qsave/seedproof/unified_stark_engine.h>
#include <consensus/qsave/stark/stark_common.h> // stark::EncodeScriptPubKey
#include <consensus/qsave/verifier_iface.h>
#include <hash.h>
#include <kernel/chainparams.h> // GetChainType (regtest-only registration guard)
#include <uint256.h>
#include <util/chaintype.h>

#include <cassert>

#include <array>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

namespace QSAVE {

uint256 SeedProofBindingDigest(const uint256& proof_public_inputs_hash)
{
    HashWriter h{TaggedHash("QSAVE/v1/seedproof-binding")};
    h.write(MakeByteSpan(proof_public_inputs_hash));
    return h.GetSHA256();
}

// ============================================================================
// Unified P2WPKH Seed-Derivation Verifier (size cap UNIFIED_MAX_PROOF_BYTES)
// ============================================================================
const uint256& QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofVerifierId()
{
    // The digit after "qsp" is the proof format byte, read from the engine as for the
    // shape id below: a change of the constraint system changes the format byte, and so
    // the verifier id, and a profile that pins the old id does not reach this verifier.
    static const uint256 id{[] {
        const std::string tag = "QSAVE/v1/stark-verifier-id/qsp" +
                                std::to_string(static_cast<unsigned>(seedproof::ustark::USTARK_MAGIC[3])) + "-p2wpkh-seedproof-v1";
        HashWriter hasher{TaggedHash(tag)};
        return hasher.GetSHA256();
    }()};
    return id;
}

namespace {
//! Shape id of one source family: the hash of a name that carries the proof format byte
//! and the family. The P2WPKH name is the one it has always been.
uint256 UnifiedShapeIdFor(const char* family_name, const char* rows = "-n16")
{
    const std::string tag = "QSAVE/v1/seedproof-shape/qsp" +
                            std::to_string(static_cast<unsigned>(seedproof::ustark::USTARK_MAGIC[3])) + "-" + family_name + rows;
    HashWriter hasher{TaggedHash(tag)};
    return hasher.GetSHA256();
}
} // namespace

const uint256& QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2PKH()
{
    static const uint256 id{UnifiedShapeIdFor("p2pkh")};
    return id;
}

const uint256& QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2SH_P2WPKH()
{
    static const uint256 id{UnifiedShapeIdFor("p2sh-p2wpkh")};
    return id;
}

const uint256& QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2TR()
{
    // Taproot: the P2TR key-path shape has 2^17 rows.
    static const uint256 id{UnifiedShapeIdFor("p2tr", "-n17")};
    return id;
}

const uint256* QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeFor(seedproof::SourceFamily family)
{
    switch (family) {
    case seedproof::SourceFamily::P2WPKH: return &UnifiedSeedProofShapeP2WPKH();
    case seedproof::SourceFamily::P2PKH: return &UnifiedSeedProofShapeP2PKH();
    case seedproof::SourceFamily::P2SH_P2WPKH: return &UnifiedSeedProofShapeP2SH_P2WPKH();
    case seedproof::SourceFamily::P2TR_KEY_PATH: return &UnifiedSeedProofShapeP2TR();
    }
    return nullptr; // no circuit for this family
}

const uint256& QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2WPKH()
{
    // The digit after "qsp" is the proof format byte (the last byte of the proof's
    // magic), read from the engine, so the shape id and the format cannot disagree.
    static const uint256 id{[] {
        const std::string tag = "QSAVE/v1/seedproof-shape/qsp" +
                                std::to_string(static_cast<unsigned>(seedproof::ustark::USTARK_MAGIC[3])) + "-p2wpkh-n16";
        HashWriter hasher{TaggedHash(tag)};
        return hasher.GetSHA256();
    }()};
    return id;
}

uint8_t Qd4NetworkIdForChain(ChainType chain)
{
    switch (chain) {
    case ChainType::MAIN: return 0x00;
    case ChainType::TESTNET: return 0x01;
    case ChainType::TESTNET4: return 0x01;
    case ChainType::SIGNET: return 0x02;
    case ChainType::REGTEST: return 0x03;
    }
    assert(false);
    return 0xFF;
}

bool QSAVEUnifiedSeedProofVerifier::Verify(const QSAVEProofVerifyInputs& inputs) const
{
    // 1. Fail-closed envelope & strict bounded size check (before any work).
    if (inputs.proof_bytes == nullptr) return false;
    const auto& blob = *inputs.proof_bytes;
    if (blob.size() < WIRE_HEADER_BYTES + 4) return false;
    //    The largest cap of any shape here; the cap of the family of the spent script is
    //    applied by VerifyUnifiedSeedStark once the family is known (step 6).
    if (blob.size() > WIRE_HEADER_BYTES + seedproof::unified::UNIFIED_MAX_PROOF_BYTES_P2TR) return false;
    if (inputs.proof_public_inputs_hash.IsNull()) return false;

    // 1b. The record must be for this node's chain: qd4_header_core byte 5 is the
    //     QD4 network_id (the QD4 record format). The proof binds the header, so a record
    //     made for another network verifies as a proof; it is refused here.
    if (blob[5] != m_qd4_network_id) return false;

    // 2. Exactly one HD_WALLET_ROOT claim per descriptor.
    if (inputs.spent_scriptpubkeys.size() != 1) return false;
    if (inputs.spent_amounts.size() != 1) return false;
    if (inputs.expected_commitments.size() != 1) return false;
    if (inputs.auth_modes.size() != 1) return false;
    if (inputs.auth_modes[0] != static_cast<int>(AuthMode::HD_WALLET_ROOT)) return false;

    // 3. Classify source_family from the actual spent prevout scriptPubKey (never trusted from wire).
    const auto fam = seedproof::ClassifySpkFamily(inputs.spent_scriptpubkeys[0]);
    //    A family with no circuit has no shape id and is refused. When the caller hands
    //    over the descriptor, its proof_shape_id must be the shape of that family: a
    //    descriptor that names one family's shape cannot carry a proof for another.
    if (!fam.has_value()) return false;
    const uint256* const shape = UnifiedSeedProofShapeFor(*fam);
    if (shape == nullptr) return false;
    if (inputs.descriptor != nullptr && inputs.descriptor->proof_shape_id != *shape) return false;

    // 4. Parse 20-byte wire prefix: qd4_header_core(16) || LE32(leaf_index).
    seedproof::unified::UnifiedSeedPublicInputs pub{};
    std::memcpy(pub.qd4_header_core.data(), blob.data(), 16);
    pub.leaf_index = static_cast<uint32_t>(blob[16]) |
                     (static_cast<uint32_t>(blob[17]) << 8) |
                     (static_cast<uint32_t>(blob[18]) << 16) |
                     (static_cast<uint32_t>(blob[19]) << 24);
    std::memcpy(pub.cx.data(), inputs.expected_commitments[0].begin(), 32);
    pub.spent_script_pub_key.assign(inputs.spent_scriptpubkeys[0].begin(),
                                    inputs.spent_scriptpubkeys[0].end());
    pub.spent_amount = static_cast<uint64_t>(inputs.spent_amounts[0]);
    pub.source_family = *fam;

    // 5. Domain-separated transaction binding (Clause 3): SeedProofBindingDigest(PPIH).
    const uint256 binding = SeedProofBindingDigest(inputs.proof_public_inputs_hash);
    std::memcpy(pub.ppih.data(), binding.begin(), 32);

    // 6. Verify the full 3-clause STARK proof + all 5 BIP public-input bindings.
    std::string why;
    return seedproof::unified::VerifyUnifiedSeedStark(
        std::span<const uint8_t>(blob.data() + WIRE_HEADER_BYTES, blob.size() - WIRE_HEADER_BYTES),
        pub, why);
}

uint64_t QSAVEUnifiedSeedProofVerifier::ExpectedProofLength(const uint256& verifier_id,
                                                            const uint256& proof_shape_id,
                                                            AggregationMode aggregation_mode,
                                                            uint32_t claim_count) const
{
    (void)verifier_id;
    (void)proof_shape_id;
    (void)aggregation_mode;
    (void)claim_count;
    return 0; // variable-length (de-duplicated Merkle multiproofs); hard-capped at 20 + UNIFIED_MAX_PROOF_BYTES in Verify().
}

std::vector<AuthMode> QSAVEUnifiedSeedProofVerifier::SupportedAuthModes() const
{
    return {AuthMode::HD_WALLET_ROOT};
}

std::vector<unsigned char> WrapUnifiedProofForConsensus(
    const std::array<uint8_t, 16>& qd4_header_core,
    uint32_t leaf_index,
    const std::vector<uint8_t>& stark_proof)
{
    std::vector<unsigned char> out;
    out.reserve(QSAVEUnifiedSeedProofVerifier::WIRE_HEADER_BYTES + stark_proof.size());
    out.insert(out.end(), qd4_header_core.begin(), qd4_header_core.end());
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<unsigned char>((leaf_index >> (8 * i)) & 0xFF));
    out.insert(out.end(), stark_proof.begin(), stark_proof.end());
    return out;
}

bool RegisterQSAVEUnifiedSeedProofVerifier(const CChainParams& params)
{
    std::optional<QSAVEProductionProfile> prof = LoadQSAVEProfile(params);
    if (!prof || !prof->loaded) return false;
    bool pinned = false;
    for (const ProofSystemProfile& ps : prof->proof_systems) {
        if (ps.verifier_id == QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofVerifierId()) {
            pinned = true;
            break;
        }
    }
    if (!pinned) return false;
    // One verifier per QD4 network id, each bound to its network for the life of
    // the process; the one registered is the active chain's.
    static const QSAVEUnifiedSeedProofVerifier verifiers[4] = {
        QSAVEUnifiedSeedProofVerifier(0x00), QSAVEUnifiedSeedProofVerifier(0x01),
        QSAVEUnifiedSeedProofVerifier(0x02), QSAVEUnifiedSeedProofVerifier(0x03)};
    const uint8_t net = Qd4NetworkIdForChain(params.GetChainType());
    if (net > 0x03) return false;
    RegisterQSAVEVerifier(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofVerifierId(), &verifiers[net]);
    return true;
}

} // namespace QSAVE
