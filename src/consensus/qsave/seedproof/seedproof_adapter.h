// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE seed-derivation second factor: the IQSAVEVerifier adapter of the
// unified seed proof (QSAVEUnifiedSeedProofVerifier, below), the verifier the
// seed lanes of a profile pin.
//
// The adapter of the STK2 scaffold (its circuit proves a
// Poseidon preimage opening of Cx and not the seed derivation) is not in this
// library. It is a test double, src/test/util/qsave_seedproof_scaffold.h,
// for the unit suite of the scaffold's own STARK (test/util/qsave_seed_stark.h). No
// profile the loader builds pins it and nothing registers it.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_SEEDPROOF_ADAPTER_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_SEEDPROOF_ADAPTER_H

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/seedproof/statement.h>
#include <consensus/qsave/verifier_iface.h>
#include <uint256.h>
#include <util/chaintype.h>

#include <cstdint>
#include <vector>

class CChainParams;

namespace QSAVE {

//! 32-byte binding digest a seed proof must commit to for a descriptor:
//! SHA256("QSAVE/v1/seedproof-binding" tagged) over the descriptor's 32-byte
//! proof_public_inputs_hash. The derivation-scheme identity is a
//! per-proof-system profile constant folded into this PPIH path (no wire
//! field).
uint256 SeedProofBindingDigest(const uint256& proof_public_inputs_hash);

// ============================================================================
// Unified P2WPKH Seed-Derivation Verifier (size cap UNIFIED_MAX_PROOF_BYTES)
// ============================================================================
//! Consensus node verifier for the complete 3-clause P2WPKH seed-derivation
//! STARK proof (Clause 1 HKDF+Poseidon Cx + Clause 2 BIP32+3xk*G+HASH160 +
//! Clause 3 PPIH, all in one single row-stacked STARK).
//!
//! Wire payload format inside QSAVEProofVerifyInputs::proof_bytes:
//!   [0..15]  : qd4_header_core (16 bytes)
//!   [16..19] : leaf_index (4 bytes LE32)
//!   [20..]   : serialized QSP\x07 unified STARK proof (<= UNIFIED_MAX_PROOF_BYTES)
//!
//! Stateless, deterministic, bounded memory & time, fail-closed.
//! QD4 `network_id` (header_core byte 5 of the QD4 record format) of a chain:
//! 0x00 mainnet, 0x01 testnet (testnet3 and testnet4), 0x02 signet, 0x03 regtest.
uint8_t Qd4NetworkIdForChain(ChainType chain);

class QSAVEUnifiedSeedProofVerifier final : public IQSAVEVerifier
{
public:
    static constexpr size_t WIRE_HEADER_BYTES = 20;

    //! A verifier is built for one chain. Verify() rejects any record whose QD4
    //! network byte is not `qd4_network_id` before it looks at the proof, so a
    //! record made for one network is never accepted on another.
    //! There is no default constructor: the network must be stated.
    explicit QSAVEUnifiedSeedProofVerifier(uint8_t qd4_network_id) : m_qd4_network_id(qd4_network_id) {}
    uint8_t Qd4NetworkId() const { return m_qd4_network_id; }

    static const uint256& UnifiedSeedProofVerifierId();
    static const uint256& UnifiedSeedProofShapeP2WPKH();
    static const uint256& UnifiedSeedProofShapeP2PKH();
    static const uint256& UnifiedSeedProofShapeP2SH_P2WPKH();
    static const uint256& UnifiedSeedProofShapeP2TR(); //!< Taproot key path
    //! The shape id of a source family, or nullptr when this verifier has no circuit for it.
    static const uint256* UnifiedSeedProofShapeFor(seedproof::SourceFamily family);

    bool Verify(const QSAVEProofVerifyInputs& inputs) const override;

    //! Variable-length within the strict UNIFIED_MAX_PROOF_BYTES cap (de-duplicated Merkle
    //! multiproofs vary by ~1-2 KiB depending on query indices); returns 0
    //! (variable-length sentinel) for the valid (verifier_id, shape, 1) tuple
    //! and enforces the hard upper bound inside Verify().
    uint64_t ExpectedProofLength(const uint256& verifier_id,
                                 const uint256& proof_shape_id,
                                 AggregationMode aggregation_mode,
                                 uint32_t claim_count) const override;

    //! Advertises HD_WALLET_ROOT: all three BIP clauses are proven soundly in-circuit.
    std::vector<AuthMode> SupportedAuthModes() const override;

private:
    const uint8_t m_qd4_network_id;
};

//! Wrap a serialized QSP\x07 STARK proof with its 20-byte consensus wire prefix
//! (qd4_header_core || LE32(leaf_index)).
std::vector<unsigned char> WrapUnifiedProofForConsensus(
    const std::array<uint8_t, 16>& qd4_header_core,
    uint32_t leaf_index,
    const std::vector<uint8_t>& stark_proof);

//! Register QSAVEUnifiedSeedProofVerifier in the global registry if the active
//! profile pins UnifiedSeedProofVerifierId(). Fail-closed; returns true iff registered.
bool RegisterQSAVEUnifiedSeedProofVerifier(const CChainParams& params);

} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_SEEDPROOF_ADAPTER_H
