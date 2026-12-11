// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/recovery/routes/route_iface.h>

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/verifier_iface.h>

#include <map>

namespace QSAVE {
namespace recovery {

namespace {
//! Startup-populated, read-only afterwards (same threading contract as the
//! IQSAVEVerifier registry). Function-local static avoids any static
//! initializer in this TU.
std::map<uint256, const IRecoveryProofVerifier*>& VerifierMap()
{
    static std::map<uint256, const IRecoveryProofVerifier*> map;
    return map;
}
} // namespace

const IRecoveryProofVerifier* GetRecoveryProofVerifier(const uint256& verifier_id)
{
    const auto& map = VerifierMap();
    const auto it = map.find(verifier_id);
    return it == map.end() ? nullptr : it->second;
}

void RegisterRecoveryProofVerifier(const uint256& verifier_id, const IRecoveryProofVerifier* verifier)
{
    VerifierMap()[verifier_id] = verifier;
}

bool SingleSourceSpendVerifierAdapter::CheckStructure(const RecoveryProofInputs& inputs) const
{
    if (inputs.interface_version != RECOVERY_PROOF_INTERFACE_VERSION) return false;
    if (inputs.items.size() != 1) return false;
    const RecoveryProofItem& item = inputs.items[0];
    if (item.sources.size() != 1) return false;
    if (item.expected_commitment.IsNull()) return false;
    if (inputs.message.IsNull() || inputs.tx_digest.IsNull()) return false;
    if (inputs.proof.empty() || inputs.proof.size() > m_max_proof_bytes) return false;
    return true;
}

bool SingleSourceSpendVerifierAdapter::Verify(const RecoveryProofInputs& inputs) const
{
    if (!CheckStructure(inputs)) return false;
    const RecoveryProofItem& item = inputs.items[0];
    const SourceDescriptor& source = item.sources[0];
    const std::vector<unsigned char> proof(inputs.proof.begin(), inputs.proof.end());

    QSAVEProofVerifyInputs in;
    in.descriptor = nullptr;
    in.proof_bytes = &proof;
    in.messages = {inputs.message};
    in.proof_public_inputs_hash = inputs.message;
    in.proof_system_id = m_proof_system_id;
    in.activation_id = inputs.activation_id;
    in.network_id = inputs.network_id;
    in.spent_scriptpubkeys = {source.script_pub_key};
    in.spent_amounts = {source.amount};
    in.expected_commitments = {item.expected_commitment};
    in.auth_modes = {static_cast<int>(AuthMode::HD_WALLET_ROOT)};
    return m_verifier.Verify(in);
}

} // namespace recovery
} // namespace QSAVE
