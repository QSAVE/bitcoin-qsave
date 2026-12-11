// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// TEST DOUBLE: the IQSAVEVerifier adapter of the STK2 scaffold proof
// (test/util/qsave_seed_stark.h).
//
// The scaffold's circuit proves knowledge of a Poseidon preimage opening Cx.
// It does not prove that Cx derives from a seed, nor that the same seed
// controls the spent script, and it draws 64-bit challenges. It is therefore
// no factor. This adapter and its registration function are here, linked
// into the unit tests only, for the unit
// suite of the scaffold's STARK (src/test/qsave_seedproof_stark_tests.cpp).
// Nothing registers this verifier outside a test, and no profile the loader
// builds pins its id.

#ifndef BITCOIN_TEST_UTIL_QSAVE_SEEDPROOF_SCAFFOLD_H
#define BITCOIN_TEST_UTIL_QSAVE_SEEDPROOF_SCAFFOLD_H

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/verifier_iface.h>
#include <uint256.h>

#include <cstdint>
#include <vector>

namespace qsave_test {

//! Stateless and deterministic.
class SeedProofScaffoldVerifier final : public QSAVE::IQSAVEVerifier
{
public:
    //! The id the scaffold had in the library.
    static const uint256& SeedProofVerifierId();

    //! The two shapes: the shape fixes the trace length, which fixes the
    //! exact serialized proof length.
    static const uint256& SeedProofShapeT18(); //!< trace 2^18
    static const uint256& SeedProofShapeT10(); //!< trace 2^10

    //! One descriptor's STK2 proof. Fail-closed cross-checks: exactly one
    //! claim; auth_mode HD_WALLET_ROOT; proof Cx == claim commitment_id; proof
    //! spk_data and amount == the spent output's; proof source_family == the
    //! family classified from the spent script; the transcript binds
    //! SeedProofBindingDigest(PPIH).
    bool Verify(const QSAVE::QSAVEProofVerifyInputs& inputs) const override;

    //! Exact length: a function of the shape and claim_count (must be 1).
    //! 0 for an unknown shape or claim_count != 1.
    uint64_t ExpectedProofLength(const uint256& verifier_id,
                                 const uint256& proof_shape_id,
                                 QSAVE::AggregationMode aggregation_mode,
                                 uint32_t claim_count) const override;

    //! Empty: the scaffold proves no auth mode sound.
    std::vector<QSAVE::AuthMode> SupportedAuthModes() const override;
};

//! Free-function form (ProofSystemProfile::expected_proof_length).
uint64_t SeedProofScaffoldExpectedLength(const uint256& verifier_id,
                                         const uint256& proof_shape_id,
                                         QSAVE::AggregationMode aggregation_mode,
                                         uint32_t claim_count);

} // namespace qsave_test

#endif // BITCOIN_TEST_UTIL_QSAVE_SEEDPROOF_SCAFFOLD_H
