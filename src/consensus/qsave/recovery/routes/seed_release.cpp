// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// See seed_release.h.

#include <consensus/qsave/recovery/routes/seed_release.h>

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/cost.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/seedproof/seedproof_adapter.h>
#include <consensus/qsave/seedproof/statement.h>
#include <consensus/qsave/seedproof/unified_seed_stark.h>
#include <consensus/qsave/verifier_iface.h>
#include <hash.h>

#include <vector>

namespace QSAVE {
namespace recovery {

uint256 SeedReleaseVerifierId()
{
    HashWriter h{TaggedHash("QSAVE/v1/seed-lane/release-verifier-id")};
    h << QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofVerifierId();
    return h.GetSHA256();
}

uint256 SeedReleaseBinding(const uint256& release_message)
{
    HashWriter h{TaggedHash("QSAVE/v1/seedproof-release")};
    h << release_message;
    return h.GetSHA256();
}

bool SeedProofReleaseVerifier::CheckStructure(const RecoveryProofInputs& inputs) const
{
    if (inputs.interface_version != RECOVERY_PROOF_INTERFACE_VERSION) return false;
    if (inputs.verifier_id != SeedReleaseVerifierId()) return false;
    if (inputs.items.size() != 1) return false;
    const RecoveryProofItem& item = inputs.items[0];
    if (item.sources.size() != 1) return false;
    if (inputs.message.IsNull() || inputs.tx_digest.IsNull()) return false;
    if (inputs.message != item.item_message) return false;
    const size_t wire_min = QSAVEUnifiedSeedProofVerifier::WIRE_HEADER_BYTES + 4;
    // The cap of the source script's own family: a Taproot proof (2^17 rows) may be
    // longer than a proof of the three 2^16 shapes, and no other family's may.
    // (A source script of no family keeps the 2^16 cap here and is refused by Verify.)
    const auto family = seedproof::ClassifySpkFamily(item.sources[0].script_pub_key);
    const size_t wire_max = QSAVEUnifiedSeedProofVerifier::WIRE_HEADER_BYTES +
                            (family.has_value() ? seedproof::unified::UnifiedMaxProofBytes(*family) : seedproof::unified::UNIFIED_MAX_PROOF_BYTES);
    if (inputs.proof.size() < SEED_RELEASE_COMMITMENT_BYTES + wire_min) return false;
    if (inputs.proof.size() > SEED_RELEASE_COMMITMENT_BYTES + wire_max) return false;
    return true;
}

bool SeedProofReleaseVerifier::Verify(const RecoveryProofInputs& inputs) const
{
    if (!CheckStructure(inputs)) return false;
    // The unified seed-proof verifier of this chain (bound to its QD4 network
    // id), from the same registry a spend uses.
    const IQSAVEVerifier* verifier = GetQSAVEVerifier(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofVerifierId());
    if (verifier == nullptr) return false;
    const RecoveryProofItem& item = inputs.items[0];
    const SourceDescriptor& source = item.sources[0];
    const uint256 cx{inputs.proof.first(SEED_RELEASE_COMMITMENT_BYTES)};
    const std::vector<unsigned char> wire(inputs.proof.begin() + SEED_RELEASE_COMMITMENT_BYTES, inputs.proof.end());

    QSAVEProofVerifyInputs in;
    in.descriptor = nullptr; // a release has no bundle descriptor; the family is taken from the source script
    in.proof_bytes = &wire;
    in.messages = {inputs.message};
    in.proof_public_inputs_hash = SeedReleaseBinding(inputs.message);
    in.activation_id = inputs.activation_id;
    in.network_id = inputs.network_id;
    in.spent_scriptpubkeys = {source.script_pub_key}; // the ORIGINAL source script
    in.spent_amounts = {source.amount};               // and its amount
    in.expected_commitments = {cx};                   // named by the releaser, bound by the proof
    in.auth_modes = {static_cast<int>(AuthMode::HD_WALLET_ROOT)};
    return verifier->Verify(in);
}

std::optional<int64_t> SeedReleaseProofCost(const QSAVEProductionProfile& profile,
                                            const std::vector<unsigned char>& source_script)
{
    const auto family = seedproof::ClassifySpkFamily(source_script);
    if (!family.has_value()) return std::nullopt;
    const uint256* shape = QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeFor(*family);
    if (shape == nullptr) return std::nullopt;
    for (const uint16_t id : {SEED_LANE_PROOF_SYSTEM_ID_P2WPKH, SEED_LANE_PROOF_SYSTEM_ID_P2PKH,
                              SEED_LANE_PROOF_SYSTEM_ID_P2SH_P2WPKH, SEED_LANE_PROOF_SYSTEM_ID_P2TR}) {
        const ProofSystemProfile* ps = profile.FindProofSystem(id);
        if (ps == nullptr || ps->proof_shape_id != *shape) continue;
        // The row of a spend's descriptor with one claim, read by the one
        // cost function (cost.cpp).
        QSAVEProofDescriptor d;
        d.aggregation_mode = AggregationMode::PER_TRANSACTION;
        d.claim_count = 1;
        d.verifier_id = ps->verifier_id;
        d.proof_shape_id = ps->proof_shape_id;
        int64_t cost = 0;
        if (!ComputedCostPerDescriptor(d, id, profile, cost) || cost <= 0) return std::nullopt;
        return cost;
    }
    return std::nullopt;
}

bool ProfileHasSeedLane(const QSAVEProductionProfile& profile)
{
    return profile.FindProofSystem(SEED_LANE_PROOF_SYSTEM_ID_P2WPKH) != nullptr &&
           profile.FindProofSystem(SEED_LANE_PROOF_SYSTEM_ID_P2PKH) != nullptr &&
           profile.FindProofSystem(SEED_LANE_PROOF_SYSTEM_ID_P2SH_P2WPKH) != nullptr &&
           profile.FindProofSystem(SEED_LANE_PROOF_SYSTEM_ID_P2TR) != nullptr;
}

bool RegisterSeedProofReleaseVerifier(const CChainParams& params)
{
    const std::optional<QSAVEProductionProfile> profile = LoadQSAVEProfile(params);
    if (!profile.has_value() || !profile->loaded || !ProfileHasSeedLane(*profile)) return false;
    static const SeedProofReleaseVerifier verifier;
    RegisterRecoveryProofVerifier(SeedReleaseVerifierId(), &verifier);
    return true;
}

} // namespace recovery
} // namespace QSAVE
