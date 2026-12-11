// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/deployment.h>

#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/verify.h> // ValidateAuthModeForScriptType / UniversalScopeScriptTypes
#include <crypto/sha256.h>

#include <map>
#include <string>

namespace QSAVE {
namespace {

uint256 Tagged(const std::string& tag, const std::vector<unsigned char>& msg)
{
    uint256 tag_hash;
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size())
        .Finalize(tag_hash.begin());
    uint256 out;
    CSHA256()
        .Write(tag_hash.begin(), 32)
        .Write(tag_hash.begin(), 32)
        .Write(msg.data(), msg.size())
        .Finalize(out.begin());
    return out;
}

void PutU8(std::vector<unsigned char>& out, uint8_t v) { out.push_back(v); }
void PutU16(std::vector<unsigned char>& out, uint16_t v)
{
    out.push_back(v & 0xff);
    out.push_back((v >> 8) & 0xff);
}
void PutU32(std::vector<unsigned char>& out, uint32_t v)
{
    for (int i = 0; i < 4; ++i) out.push_back((v >> (8 * i)) & 0xff);
}
void PutI32(std::vector<unsigned char>& out, int32_t v) { PutU32(out, static_cast<uint32_t>(v)); }
void PutI64(std::vector<unsigned char>& out, int64_t v)
{
    const auto u = static_cast<uint64_t>(v);
    for (int i = 0; i < 8; ++i) out.push_back((u >> (8 * i)) & 0xff);
}
void PutU256(std::vector<unsigned char>& out, const uint256& v)
{
    out.insert(out.end(), v.begin(), v.end());
}

//! Written at startup registration only, read afterwards (the verifier and
//! route registries follow the same rule).
std::map<uint256, const IQSAVENativePathRule*>& NativeRules()
{
    static std::map<uint256, const IQSAVENativePathRule*> rules;
    return rules;
}

} // namespace

// ---------------------------------------------------------------------
// Post-quantum-native registry
// ---------------------------------------------------------------------

void RegisterQSAVENativePathRule(const uint256& rule_hash, const IQSAVENativePathRule* rule)
{
    NativeRules()[rule_hash] = rule;
}

const IQSAVENativePathRule* GetQSAVENativePathRule(const uint256& rule_hash)
{
    const auto it = NativeRules().find(rule_hash);
    return it == NativeRules().end() ? nullptr : it->second;
}

bool MatchesNativeExecutedPath(const std::vector<QSAVENativePathEntry>& registry,
                               const CTxOut& prevout, const CTxIn& txin)
{
    for (const QSAVENativePathEntry& entry : registry) {
        const IQSAVENativePathRule* rule = GetQSAVENativePathRule(entry.output_and_executed_path_rule_hash);
        if (rule != nullptr && rule->MatchesExecutedPath(prevout, txin)) return true;
    }
    return false;
}

bool MatchesNativeOutput(const std::vector<QSAVENativePathEntry>& registry,
                         const CScript& script_pub_key)
{
    for (const QSAVENativePathEntry& entry : registry) {
        const IQSAVENativePathRule* rule = GetQSAVENativePathRule(entry.output_and_executed_path_rule_hash);
        if (rule != nullptr && rule->MatchesOutput(script_pub_key)) return true;
    }
    return false;
}

std::vector<unsigned char> EncodeNativeRegistry(const std::vector<QSAVENativePathEntry>& registry)
{
    std::vector<unsigned char> enc;
    PutU32(enc, static_cast<uint32_t>(registry.size()));
    for (const QSAVENativePathEntry& e : registry) {
        PutU256(enc, e.native_path_id);
        PutU16(enc, e.native_path_version);
        PutU256(enc, e.output_and_executed_path_rule_hash);
        PutU256(enc, e.authorization_statement_hash);
        PutU256(enc, e.verifier_id);
        PutU256(enc, e.verifier_program_hash);
        PutU256(enc, e.transaction_message_id);
        PutU256(enc, e.canonical_encoding_id);
        PutU256(enc, e.cost_table_id);
        PutU256(enc, e.test_vector_suite_id);
        PutU256(enc, e.activation_id);
    }
    return enc;
}

uint256 ComputeNativeRegistryHash(const std::vector<QSAVENativePathEntry>& registry)
{
    return Tagged("QSAVE/registry/pq-native/v1", EncodeNativeRegistry(registry));
}

// ---------------------------------------------------------------------
// Cost table, automatic-factor registry, mandatory-factor policy
// ---------------------------------------------------------------------

std::vector<unsigned char> EncodeCostTable(const QSAVEProductionProfile& profile)
{
    std::vector<unsigned char> enc;
    PutU32(enc, static_cast<uint32_t>(profile.cost_table.size()));
    for (const QSAVECostTableEntry& row : profile.cost_table) {
        PutU256(enc, row.verifier_id);
        PutU256(enc, row.proof_shape_id);
        PutU8(enc, static_cast<uint8_t>(row.aggregation_mode));
        PutI64(enc, row.fixed_cost);
        PutI64(enc, row.per_claim_cost);
        PutU32(enc, static_cast<uint32_t>(row.piecewise_surcharge.size()));
        for (const QSAVECostTableEntry::SurchargeRange& r : row.piecewise_surcharge) {
            PutU32(enc, r.first_claim_count);
            PutU32(enc, r.last_claim_count);
            PutI64(enc, r.surcharge);
        }
    }
    PutI64(enc, profile.consensus_limits.max_verify_cost_per_tx);
    PutI64(enc, profile.consensus_limits.max_verify_cost_per_block);
    return enc;
}

uint256 ComputeCostTableId(const QSAVEProductionProfile& profile)
{
    return Tagged("QSAVE/cost-table/v1", EncodeCostTable(profile));
}

std::vector<unsigned char> EncodeAutomaticFactorRegistry(const QSAVEProductionProfile& profile)
{
    std::vector<unsigned char> enc;
    PutU32(enc, static_cast<uint32_t>(profile.proof_systems.size()));
    for (const ProofSystemProfile& ps : profile.proof_systems) {
        PutU16(enc, ps.proof_system_id);
        PutU256(enc, ps.verifier_id);
        PutU256(enc, ps.verifier_program_hash);
        PutU256(enc, ps.proof_shape_id);
        PutU256(enc, ps.proof_public_input_layout_hash);
        PutU8(enc, static_cast<uint8_t>(FactorActivationMode::OPTIONAL));
        PutU8(enc, static_cast<uint8_t>(ps.direct_auth_modes.size()));
        for (AuthMode mode : ps.direct_auth_modes) PutU8(enc, static_cast<uint8_t>(mode));
        PutU8(enc, static_cast<uint8_t>(ps.aggregation_modes.size()));
        for (AggregationMode mode : ps.aggregation_modes) PutU8(enc, static_cast<uint8_t>(mode));
        PutU8(enc, ps.production_aggregation_required ? 1 : 0);
    }
    return enc;
}

uint256 ComputeAutomaticFactorRegistryHash(const QSAVEProductionProfile& profile)
{
    return Tagged("QSAVE/registry/automatic-factor/v1", EncodeAutomaticFactorRegistry(profile));
}

std::vector<unsigned char> EncodeMandatoryFactorPolicy(const QSAVEProductionProfile& profile)
{
    std::vector<unsigned char> enc;
    const std::vector<PrevoutScriptType>& scope = UniversalScopeScriptTypes();
    PutU8(enc, static_cast<uint8_t>(scope.size()));
    for (PrevoutScriptType type : scope) {
        std::vector<unsigned char> pairs;
        uint8_t count = 0;
        for (const ProofSystemProfile& ps : profile.proof_systems) {
            for (AuthMode mode : ps.direct_auth_modes) {
                if (!ValidateAuthModeForScriptType(type, mode)) continue;
                PutU16(pairs, ps.proof_system_id);
                PutU8(pairs, static_cast<uint8_t>(mode));
                ++count;
            }
        }
        PutU8(enc, static_cast<uint8_t>(type));
        PutU8(enc, count);
        enc.insert(enc.end(), pairs.begin(), pairs.end());
        PutU8(enc, static_cast<uint8_t>(NoFactorConsequence::PROTECTIVE_RECOVERY));
    }
    return enc;
}

uint256 ComputeMandatoryFactorPolicyHash(const QSAVEProductionProfile& profile)
{
    return Tagged("QSAVE/policy/mandatory-factor/v1", EncodeMandatoryFactorPolicy(profile));
}

// ---------------------------------------------------------------------
// Deployment profile
// ---------------------------------------------------------------------

std::vector<unsigned char> QSAVEDeploymentProfile::CanonicalEncode() const
{
    std::vector<unsigned char> enc;
    PutU16(enc, profile_version);
    PutU256(enc, network_id);
    PutU256(enc, activation_id);
    PutI32(enc, optional_height);
    PutI32(enc, enforcement_height);
    PutI32(enc, watermark_cutoff_height);
    PutU8(enc, scope_mode);
    PutU256(enc, post_quantum_native_registry_hash);
    PutU256(enc, automatic_factor_registry_hash);
    PutU256(enc, mandatory_factor_policy_hash);
    PutU256(enc, recovery_profile_hash);
    PutU256(enc, carrier_format_id);
    PutI64(enc, maximum_recovery_fee_rate);
    PutI64(enc, maximum_recovery_absolute_fee);
    PutU256(enc, consensus_cost_table_id);
    PutU256(enc, test_vector_suite_id);
    if (optional_stage_mode != 0) PutU8(enc, optional_stage_mode); // optional-stage switch, see deployment.h
    return enc;
}

QSAVEDeploymentProfile BuildDeploymentProfile(const QSAVEProductionProfile& base,
                                              const recovery::QSAVERecoveryProfile& rec)
{
    QSAVEDeploymentProfile d;
    d.profile_version = base.profile_version;
    d.network_id = base.network_id;
    d.activation_id = base.activation_id;
    d.optional_height = base.qsave_optional_spend_height;
    d.enforcement_height = base.qsave_mandatory_height;
    d.watermark_cutoff_height = base.watermark_cutoff_height;
    d.scope_mode = static_cast<uint8_t>(rec.scope_mode);
    d.post_quantum_native_registry_hash = rec.post_quantum_native_registry_hash;
    d.automatic_factor_registry_hash = rec.automatic_factor_registry_hash;
    d.mandatory_factor_policy_hash = rec.mandatory_factor_policy_hash;
    d.recovery_profile_hash = rec.recovery_profile_hash;
    d.carrier_format_id = base.carrier_format_id;
    d.maximum_recovery_fee_rate = rec.maximum_recovery_fee_rate;
    d.maximum_recovery_absolute_fee = rec.maximum_recovery_absolute_fee;
    d.consensus_cost_table_id = base.cost_table_id;
    d.test_vector_suite_id = base.test_vector_suite_id;
    d.optional_stage_mode = static_cast<uint8_t>(base.optional_stage_mode);
    return d;
}

uint256 ComputeDeploymentProfileHash(const QSAVEDeploymentProfile& deployment)
{
    return Tagged("QSAVE/deployment-profile/v1", deployment.CanonicalEncode());
}

} // namespace QSAVE
