// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// TEST DOUBLE. See qsave_seedproof_scaffold.h.

#include <test/util/qsave_seedproof_scaffold.h>

#include <test/util/qsave_seed_stark.h>
#include <consensus/qsave/seedproof/seedproof_adapter.h> // SeedProofBindingDigest
#include <consensus/qsave/seedproof/statement.h>
#include <consensus/qsave/stark/stark_common.h> // stark::EncodeScriptPubKey
#include <hash.h>

#include <array>
#include <optional>
#include <span>

namespace qsave_test {

namespace {

//! Serialize an STK2 proof's 4-Fp Cx to the 32-byte wire form for comparison
//! against the claim's commitment_id.
uint256 CxBytes(const QSAVE::seedproof::SeedStarkProof& p)
{
    unsigned char bytes[32];
    for (int i = 0; i < 4; ++i) p.cx[i].Serialize(bytes + i * 8);
    uint256 out;
    std::copy(bytes, bytes + 32, out.begin());
    return out;
}


} // namespace

const uint256& SeedProofScaffoldVerifier::SeedProofVerifierId()
{
    static const uint256 id{[] {
        HashWriter hasher{TaggedHash("QSAVE/v1/stark-verifier-id/stk2-seedproof-v01")};
        return hasher.GetSHA256();
    }()};
    return id;
}

const uint256& SeedProofScaffoldVerifier::SeedProofShapeT18()
{
    static const uint256 id{[] {
        HashWriter hasher{TaggedHash("QSAVE/v1/seedproof-shape/t18")};
        return hasher.GetSHA256();
    }()};
    return id;
}

const uint256& SeedProofScaffoldVerifier::SeedProofShapeT10()
{
    static const uint256 id{[] {
        HashWriter hasher{TaggedHash("QSAVE/v1/seedproof-shape/t10")};
        return hasher.GetSHA256();
    }()};
    return id;
}

uint64_t SeedProofScaffoldExpectedLength(const uint256& verifier_id,
                                         const uint256& proof_shape_id,
                                         QSAVE::AggregationMode aggregation_mode,
                                         uint32_t claim_count)
{
    (void)aggregation_mode;
    if (verifier_id != SeedProofScaffoldVerifier::SeedProofVerifierId()) return 0;
    // The seed statement is per-input: exactly one claim per descriptor.
    if (claim_count != 1) return 0;
    uint32_t trace_length = 0;
    if (proof_shape_id == SeedProofScaffoldVerifier::SeedProofShapeT18()) {
        trace_length = QSAVE::seedproof::SEED_TRACE_LENGTH_PRODUCTION;
    } else if (proof_shape_id == SeedProofScaffoldVerifier::SeedProofShapeT10()) {
        trace_length = QSAVE::seedproof::SEED_TRACE_LENGTH_REGTEST;
    } else {
        return 0;
    }
    return QSAVE::seedproof::SeedProofExactLength(trace_length);
}

bool SeedProofScaffoldVerifier::Verify(const QSAVE::QSAVEProofVerifyInputs& inputs) const
{
    // Fail closed on any malformed/empty payload or unset binding.
    if (inputs.proof_bytes == nullptr) return false;
    if (inputs.proof_bytes->empty()) return false;
    if (inputs.proof_public_inputs_hash.IsNull()) return false;

    // The seed statement authorizes ONE input: exactly one claim per
    // descriptor (wallets split multi-input spends across descriptors).
    if (inputs.spent_scriptpubkeys.size() != 1) return false;
    if (inputs.spent_amounts.size() != 1) return false;
    if (inputs.expected_commitments.size() != 1) return false;
    if (inputs.auth_modes.size() != 1) return false;

    // This lane proves HD_WALLET_ROOT and nothing else. No verifier
    // in this tree proves SCRIPT_POLICY_ROOT or ACCOUNT_ROOT. Fail closed on
    // both.
    if (inputs.auth_modes[0] != static_cast<int>(QSAVE::AuthMode::HD_WALLET_ROOT)) return false;

    QSAVE::seedproof::SeedStarkProof p;
    const std::vector<unsigned char>& blob = *inputs.proof_bytes;
    if (!QSAVE::seedproof::DeserializeSeedProof(std::span<const unsigned char>(blob.data(), blob.size()),
                                         p)) {
        return false;
    }

    // COMMITMENT BINDING (the one-commitment-object rule): the proof's Cx must
    // equal the claim's commitment_id, so the prover cannot substitute a
    // different authority than the bundle named for this UTXO.
    if (CxBytes(p) != inputs.expected_commitments[0]) return false;

    // UTXO BINDING: spk_data/amount must equal the ACTUAL spent prevout.
    {
        std::array<QSAVE::stark::Fp, QSAVE::stark::SPK_FP_COUNT> expected_spk;
        if (!QSAVE::stark::EncodeScriptPubKey(inputs.spent_scriptpubkeys[0], expected_spk)) return false;
        for (uint32_t j = 0; j < QSAVE::stark::SPK_FP_COUNT; ++j) {
            if (p.spk_data[j] != expected_spk[j]) return false;
        }
        const QSAVE::stark::Fp expected_amount(
            static_cast<uint64_t>(inputs.spent_amounts[0]) % QSAVE::stark::Fp::MODULUS);
        if (p.amount != expected_amount) return false;
    }

    // FAMILY BINDING: the declared source_family must equal the family
    // CLASSIFIED from the actual spent script bytes (the seed-derivation draft, Public inputs: "the
    // constructed script's actual family MUST match it"). Unrecognized shapes
    // (not one of the four v1 single-key families) fail closed.
    {
        const std::optional<QSAVE::seedproof::SourceFamily> fam =
            QSAVE::seedproof::ClassifySpkFamily(inputs.spent_scriptpubkeys[0]);
        if (!fam.has_value()) return false;
        if (p.source_family != QSAVE::stark::Fp(static_cast<uint64_t>(*fam))) return false;
    }

    // TRANSACTION BINDING (clause 3): the proof transcript must bind this
    // descriptor's PPIH through the domain-separated binding digest.
    const uint256 binding = QSAVE::SeedProofBindingDigest(inputs.proof_public_inputs_hash);
    std::span<const unsigned char> binding32(binding.data(), binding.size());

    return QSAVE::seedproof::VerifySeedProofCore(p, binding32);
}

uint64_t SeedProofScaffoldVerifier::ExpectedProofLength(const uint256& verifier_id,
                                                     const uint256& proof_shape_id,
                                                     QSAVE::AggregationMode aggregation_mode,
                                                     uint32_t claim_count) const
{
    return SeedProofScaffoldExpectedLength(verifier_id, proof_shape_id, aggregation_mode,
                                           claim_count);
}

std::vector<QSAVE::AuthMode> SeedProofScaffoldVerifier::SupportedAuthModes() const
{
    // EMPTY: the v0x01 circuit proves knowledge of a Poseidon
    // preimage opening Cx — NOT the seed-derivation relation — so no auth mode
    // is advertised as proven. Verify() still gates claims to HD_WALLET_ROOT
    // (the mode this lane exists for); advertising it here would let a future
    // production profile pinning this verifier_id pass the startup capability
    // cross-check with an unsound circuit. Advertise HD_WALLET_ROOT only when
    // the clause-1/2 AIR lands.
    return {};
}

} // namespace qsave_test
