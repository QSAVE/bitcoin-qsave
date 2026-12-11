// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: JSON-RPC surface for the QSAVE post-quantum second-factor soft fork
// (response shapes per the QSAVE protocol specification, "Required RPC
// Response Fields" and "Node And Wallet Capability Detection"). These are
// node-level RPCs (no wallet): they report the chain's QSAVE deployment/profile
// state, classify a UTXO for QSAVE scope, decode a QSAVE spend-carrier bundle
// from a raw transaction, and run the consensus two-phase validation against the
// live UTXO view for local verification. Wallet proving RPCs
// (walletcreateqsaveproof / walletprocessqsavepsbt) live in the wallet.

#include <bitcoin-build-config.h> // IWYU pragma: keep   // QSAVE: ENABLE_WALLET for getqsaveinfo wallet_qsave_available
#include <chainparams.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/qsave/bundle.h>
#include <consensus/qsave/carrier.h>
#include <consensus/qsave/errors.h>
#include <consensus/qsave/message.h>            // QSAVE: producer (createqsavefactorspend)
#include <consensus/qsave/profile.h>
#include <consensus/qsave/scripttype.h>
#include <consensus/qsave/recovery/pool.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/recovery/record.h>
#include <consensus/qsave/recovery/template.h>
#include <consensus/qsave/verify.h>
#include <consensus/qsave/cost.h>                // QSAVE: estimateqsavepair
#include <consensus/qsave/pair.h>                // QSAVE: estimateqsavepair
#include <consensus/qsave/recovery/redirect.h>   // QSAVE: getqsaverecoveryentry
#include <consensus/qsave/recovery/source.h>     // QSAVE: getqsaverecoveryentry
#include <consensus/qsave/seedproof/seedproof_adapter.h>   // QSAVE: estimateqsavepair
#include <consensus/qsave/seedproof/unified_seed_stark.h>  // QSAVE: estimateqsavepair
#include <crypto/slhdsa.h>                       // QSAVE: getqsaveregistry
#include <hash.h>                                // QSAVE: estimateqsavepair
#include <node/blockstorage.h>                   // QSAVE: getqsaverecoveryentry
#include <policy/policy.h>                       // QSAVE: estimateqsavepair
#include <undo.h>                                // QSAVE: getqsaverecoveryentry
#include <consensus/qsave/verifier_iface.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <crypto/sha256.h>                       // QSAVE: P2WSH program = SHA256(witnessscript)
#include <net.h>                                 // QSAVE: CConnman::GetLocalServices() (local_services_qsave_required)
#include <script/script.h>
#include <node/context.h>
#include <node/qsave_args.h>                     // QSAVE: process-wide QSAVE args (getqsaveinfo)
#include <policy/feerate.h>
#include <protocol.h>                            // QSAVE: NODE_QSAVE_REQUIRED service flag
#include <primitives/transaction.h>
#include <rpc/blockchain.h>
#include <rpc/protocol.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <txdb.h>
#include <consensus/qsave/registered/anchor_index.h>
#include <consensus/qsave/registered/record.h>
#include <consensus/qsave/registered/registry.h>
#include <consensus/qsave/registered/lane.h>
#include <consensus/qsave/registered/multisig_factor.h>
#include <sync.h>
#include <txmempool.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <node/qsave_activation.h> // QSAVE: the one stage gate
#include <validation.h>

#include <algorithm>
#include <array>
#include <optional>
#include <span>
#include <string>
#include <vector>

using node::NodeContext;

namespace {

// QSAVE: string forms of the consensus enums for the RPC surface. These are
// human-readable labels only (the wire form is the underlying byte); they are
// stable so test harnesses can match on them.
const char* AuthModeName(QSAVE::AuthMode mode)
{
    switch (mode) {
    case QSAVE::AuthMode::HD_WALLET_ROOT: return "HD_WALLET_ROOT";
    case QSAVE::AuthMode::ACCOUNT_ROOT: return "ACCOUNT_ROOT";
    case QSAVE::AuthMode::SCRIPT_POLICY_ROOT: return "SCRIPT_POLICY_ROOT";
    }
    return "UNKNOWN";
}

// QSAVE: string form of the operational enable mode for getqsaveinfo. The
// labels match the -qsave=<off|auto|on|required> CLI spelling so a harness can
// match on getqsaveinfo.mode == "required".
const char* QSAVEEnableModeName(node::QSAVEEnableMode mode)
{
    switch (mode) {
    case node::QSAVEEnableMode::OFF: return "off";
    case node::QSAVEEnableMode::AUTO: return "auto";
    case node::QSAVEEnableMode::ON: return "on";
    case node::QSAVEEnableMode::REQUIRED: return "required";
    }
    return "off";
}

const char* AggregationModeName(QSAVE::AggregationMode mode)
{
    switch (mode) {
    case QSAVE::AggregationMode::PER_TRANSACTION: return "PER_TRANSACTION";
    case QSAVE::AggregationMode::PER_AUTH_GROUP: return "PER_AUTH_GROUP";
    }
    return "UNKNOWN";
}

const char* PrevoutScriptTypeName(QSAVE::PrevoutScriptType type)
{
    switch (type) {
    case QSAVE::PrevoutScriptType::P2PK: return "P2PK";
    case QSAVE::PrevoutScriptType::P2PKH: return "P2PKH";
    case QSAVE::PrevoutScriptType::P2SH_LEGACY_SCRIPT: return "P2SH_LEGACY_SCRIPT";
    case QSAVE::PrevoutScriptType::P2WPKH: return "P2WPKH";
    case QSAVE::PrevoutScriptType::P2WSH: return "P2WSH";
    case QSAVE::PrevoutScriptType::P2TR: return "P2TR";
    case QSAVE::PrevoutScriptType::BARE_MULTISIG: return "BARE_MULTISIG";
    case QSAVE::PrevoutScriptType::BARE_SCRIPT: return "BARE_SCRIPT";
    case QSAVE::PrevoutScriptType::PROVABLY_UNSPENDABLE: return "PROVABLY_UNSPENDABLE";
    case QSAVE::PrevoutScriptType::UNKNOWN_STANDARD: return "UNKNOWN_STANDARD";
    case QSAVE::PrevoutScriptType::UNKNOWN_NONSTANDARD: return "UNKNOWN_NONSTANDARD";
    case QSAVE::PrevoutScriptType::P2SH_P2WPKH: return "P2SH_P2WPKH";
    case QSAVE::PrevoutScriptType::P2SH_P2WSH: return "P2SH_P2WSH";
    }
    return "UNKNOWN";
}

const char* ChunkRoleName(QSAVE::ChunkRole role)
{
    switch (role) {
    case QSAVE::ChunkRole::BINDING_DATA: return "BINDING_DATA";
    case QSAVE::ChunkRole::PROOF_PAYLOAD: return "PROOF_PAYLOAD";
    }
    return "UNKNOWN";
}

//! The name getqsaveutxostatus and listqsavevulnerable give a factor path.
const char* FactorPathName(QSAVE::FactorPathKind kind)
{
    switch (kind) {
    case QSAVE::FactorPathKind::NONE: return "none";
    case QSAVE::FactorPathKind::MULTISIG_ONLY: return "multisig_only";
    case QSAVE::FactorPathKind::SINGLE_KEY: return "single_key";
    }
    return "none";
}

// QSAVE: the auth modes permitted for a prevout script type, as
// getqsaveutxostatus reports them. Taken from the consensus rule itself
// (QSAVE::ValidateAuthModeForScriptType, src/consensus/qsave/verify.cpp), so the
// RPC cannot say otherwise: a type consensus permits no mode for (P2PK, bare
// multisig, bare script, unspendable, unknown) reports none. The order is
// HD_WALLET_ROOT, ACCOUNT_ROOT, SCRIPT_POLICY_ROOT.
std::vector<QSAVE::AuthMode> PermittedAuthModes(QSAVE::PrevoutScriptType type)
{
    std::vector<QSAVE::AuthMode> modes;
    for (const QSAVE::AuthMode mode : {QSAVE::AuthMode::HD_WALLET_ROOT,
                                       QSAVE::AuthMode::ACCOUNT_ROOT,
                                       QSAVE::AuthMode::SCRIPT_POLICY_ROOT}) {
        if (QSAVE::ValidateAuthModeForScriptType(type, mode)) modes.push_back(mode);
    }
    return modes;
}

// QSAVE: resolve the QSAVE deployment heights + active state for the chain tip.
// optional/mandatory activation are pure height gates,
// keyed off the consensus params heights and the active chain height.
struct QSAVEDeploymentView {
    int current_height{-1};
    int optional_height{0};
    int mandatory_height{0};
    bool optional_active{false};
    bool mandatory_active{false};
    node::QSAVEActivationStatus status{node::QSAVEActivationStatus::NO_PROFILE};
};

QSAVEDeploymentView ResolveDeployment(const ChainstateManager& chainman)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    QSAVEDeploymentView v;
    const Consensus::Params& consensus = chainman.GetConsensus();
    v.optional_height = consensus.qsave_optional_spend_height;
    v.mandatory_height = consensus.qsave_mandatory_height;
    const CBlockIndex* tip = chainman.ActiveChain().Tip();
    v.current_height = tip ? tip->nHeight : -1;
    // QSAVE: report capability for the NEXT block (tip+1) — the
    // height the mempool actually enforces against — not the current tip; and gate
    // mandatory on optional, matching the consensus rule (validation.cpp
    // ResolveQSAVEDeployment: mandatory_active = optional_active && h >= mandatory).
    // QSAVE: the one stage gate, for the block after the tip.
    if (v.current_height >= 0) {
        const node::QSAVEActivation act{QSAVEActivationAfter(tip, chainman)};
        v.optional_active = act.stage.optional_active;
        v.mandatory_active = act.stage.mandatory_active;
        v.status = act.status;
    }
    return v;
}

// QSAVE: serialize a parsed bundle to a JSON object (shared by decodeqsavebundle
// and verifyqsavebundle).
UniValue BundleToUniv(const QSAVE::QSAVEBundle& bundle)
{
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("version", (int)bundle.version);
    obj.pushKV("proof_system_id", (int)bundle.proof_system_id);
    obj.pushKV("activation_id", bundle.activation_id.GetHex());
    obj.pushKV("aggregation_mode", AggregationModeName(bundle.aggregation_mode));

    UniValue binding(UniValue::VOBJ);
    binding.pushKV("claims_root", bundle.binding_header.claims_root.GetHex());
    binding.pushKV("proof_descriptor_root", bundle.binding_header.proof_descriptor_root.GetHex());
    binding.pushKV("metadata_hash", bundle.binding_header.metadata_hash.GetHex());
    binding.pushKV("binding_flags", (uint64_t)bundle.binding_header.binding_flags);
    obj.pushKV("binding_header", std::move(binding));

    UniValue transport(UniValue::VOBJ);
    transport.pushKV("binding_header_hash", bundle.transport_header.binding_header_hash.GetHex());
    transport.pushKV("proof_payload_count", (int)bundle.transport_header.proof_payload_count);
    transport.pushKV("expected_proof_payload_lengths_hash", bundle.transport_header.expected_proof_payload_lengths_hash.GetHex());
    transport.pushKV("carrier_chunk_count", (int)bundle.transport_header.carrier_chunk_count);
    transport.pushKV("carrier_chunk_layout_hash", bundle.transport_header.carrier_chunk_layout_hash.GetHex());
    obj.pushKV("transport_header", std::move(transport));

    UniValue claims(UniValue::VARR);
    for (const QSAVE::QSAVEClaim& c : bundle.claims) {
        UniValue jc(UniValue::VOBJ);
        jc.pushKV("input_index", (uint64_t)c.input_index);
        jc.pushKV("prevout", c.prevout.ToString());
        jc.pushKV("prevout_script_type", PrevoutScriptTypeName(c.prevout_script_type));
        jc.pushKV("auth_mode", AuthModeName(c.auth_mode));
        jc.pushKV("commitment_id", c.commitment_id.GetHex());
        jc.pushKV("policy_id", c.policy_id.GetHex());
        jc.pushKV("proof_descriptor_index", (uint64_t)c.proof_descriptor_index);
        jc.pushKV("aggregate_claim_index", (uint64_t)c.aggregate_claim_index);
        jc.pushKV("claim_metadata_hash", c.claim_metadata_hash.GetHex());
        claims.push_back(std::move(jc));
    }
    obj.pushKV("claims", std::move(claims));

    UniValue descriptors(UniValue::VARR);
    for (const QSAVE::QSAVEProofDescriptor& d : bundle.proof_descriptors) {
        UniValue jd(UniValue::VOBJ);
        jd.pushKV("proof_payload_index", (uint64_t)d.proof_payload_index);
        jd.pushKV("aggregation_mode", AggregationModeName(d.aggregation_mode));
        jd.pushKV("first_claim_index", (uint64_t)d.first_claim_index);
        jd.pushKV("claim_count", (uint64_t)d.claim_count);
        jd.pushKV("claims_root", d.claims_root.GetHex());
        jd.pushKV("qsave_messages_root", d.qsave_messages_root.GetHex());
        jd.pushKV("proof_public_inputs_hash", d.proof_public_inputs_hash.GetHex());
        jd.pushKV("verifier_id", d.verifier_id.GetHex());
        jd.pushKV("proof_shape_id", d.proof_shape_id.GetHex());
        descriptors.push_back(std::move(jd));
    }
    obj.pushKV("proof_descriptors", std::move(descriptors));

    UniValue proofs(UniValue::VARR);
    for (const std::vector<unsigned char>& p : bundle.proofs) {
        proofs.push_back(HexStr(p));
    }
    obj.pushKV("proofs", std::move(proofs));
    obj.pushKV("metadata", HexStr(bundle.metadata));
    return obj;
}

} // namespace

static RPCMethod getqsaveinfo()
{
    return RPCMethod{
        "getqsaveinfo",
        "Returns QSAVE post-quantum second-factor soft fork state for the current chain.\n"
        "Reports the operational configuration (mode/profile/advertisement), the\n"
        "deployment activation state, the active production-profile values (proof\n"
        "system, carrier/cost identifiers, consensus and policy limits), and node\n"
        "capability flags.\n"
        "When QSAVE is disabled \"enabled\" is false (fail closed), the profile-derived\n"
        "fields are null, and \"disabled_reason\" explains why (no profile pinned for\n"
        "this chain, the operational mode is off, or the profile failed to load).\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::BOOL, "enabled", "True if a QSAVE production profile is loaded for this chain"},
                {RPCResult::Type::BOOL, "optional_spend_active", "True if the optional QSAVE spend stage is active at the tip"},
                {RPCResult::Type::BOOL, "mandatory_active", "True if mandatory QSAVE is active at the tip"},
                {RPCResult::Type::NUM, "optional_spend_height", "Height at which the optional stage activates"},
                {RPCResult::Type::NUM, "mandatory_height", "Height at which mandatory QSAVE activates"},
                {RPCResult::Type::NUM, "current_height", "Active chain height"},
                {RPCResult::Type::OBJ, "activation", "How the two heights are switched on (doc/qsave/activation-design-note.md)",
                    {
                        {RPCResult::Type::STR, "mode", "'flag_height' (heights apply unconditionally) or 'signalled' (heights apply only on a chain that locked in before the optional height)"},
                        {RPCResult::Type::STR, "status", "For the block after the tip: no_profile, flag_height, undecided (signalled, below the optional height), activated or failed"},
                        {RPCResult::Type::NUM, "bit", "Version bit of the 'qsave' deployment"},
                        {RPCResult::Type::NUM, "period", "Signalling period in blocks"},
                        {RPCResult::Type::NUM, "threshold", "Signalling blocks needed in one period"},
                        {RPCResult::Type::BOOL, "test_doubles", "Always false: this node has no placeholder verifier on any chain (the field is kept for callers that read it)"},
                    }},
                {RPCResult::Type::STR_HEX, "activation_id", /*optional=*/true, "The profile activation id"},
                {RPCResult::Type::STR_HEX, "network_id", /*optional=*/true, "The profile network id (consensus_domain component)"},
                {RPCResult::Type::STR_HEX, "canonical_encoding_id", /*optional=*/true, "The v1-wide canonical encoding id (consensus_domain component)"},
                {RPCResult::Type::STR_HEX, "cost_table_id", /*optional=*/true, "The profile cost table id (consensus_domain component)"},
                {RPCResult::Type::NUM, "proof_system_id", /*optional=*/true, "The id of the profile's first proof system (the one the qsaveprofile peer message names). A profile has several: see proof_systems"},
                {RPCResult::Type::ARR, "proof_systems", /*optional=*/true, "Every proof system of the loaded profile, in profile order",
                    {{RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::NUM, "proof_system_id", "The proof system id"},
                            {RPCResult::Type::STR_HEX, "verifier_id", "The verifier id it pins"},
                            {RPCResult::Type::STR_HEX, "proof_shape_id", "The proof shape id it pins"},
                            {RPCResult::Type::ARR, "aggregation_modes", "The aggregation modes it permits",
                                {{RPCResult::Type::STR, "", "aggregation mode"}}},
                            {RPCResult::Type::ARR, "direct_auth_modes", "The auth modes it declares",
                                {{RPCResult::Type::STR, "", "auth mode"}}},
                            {RPCResult::Type::BOOL, "verifier_available", "True if its verifier id resolves to a registered verifier on this node"},
                        }}}},
                {RPCResult::Type::STR_HEX, "verifier_id", /*optional=*/true, "The verifier id of the profile's first proof system"},
                {RPCResult::Type::STR_HEX, "proof_shape_id", /*optional=*/true, "The proof shape id of the profile's first proof system (consensus_domain component)"},
                {RPCResult::Type::BOOL, "verifier_available", "True if a profile is loaded and the verifier id of every one of its proof systems resolves to a registered verifier on this node"},
                {RPCResult::Type::STR_HEX, "carrier_format_id", /*optional=*/true, "Carrier format id"},
                {RPCResult::Type::STR, "carrier_kind", /*optional=*/true, "op_return or paired_proof_tx (paired_proof_tx is the deployment carrier; op_return is for tests of the base rule)"},
                {RPCResult::Type::STR, "optional_stage_mode", /*optional=*/true, "Whether the rules are consensus rules or relay policy only between the optional and the mandatory height: consensus or relay"},
                {RPCResult::Type::STR_HEX, "pair_carrier_script", /*optional=*/true, "Paired carrier: the reserved carrier scriptPubKey"},
                {RPCResult::Type::STR_HEX, "pair_proof_output_script", /*optional=*/true, "Paired carrier: the proof transaction's one output script"},
                {RPCResult::Type::STR, "pair_placement", /*optional=*/true, "Paired carrier: adjacent or later"},
                {RPCResult::Type::STR_HEX, "verifier_cost_table_id", /*optional=*/true, "Cost table id"},
                {RPCResult::Type::ARR, "aggregation_modes", /*optional=*/true, "Aggregation modes of the profile's first proof system (each system's own are in proof_systems)",
                    {{RPCResult::Type::STR, "", "aggregation mode"}}},
                {RPCResult::Type::BOOL, "production_aggregation_required", /*optional=*/true, "True if the profile's first proof system rejects a non-aggregate bundle"},
                {RPCResult::Type::STR, "carrier", /*optional=*/true, "Spend-carrier transport format identifier"},
                {RPCResult::Type::STR, "binding_header", /*optional=*/true, "Binding-header format identifier"},
                {RPCResult::Type::STR, "proof_payload_transport", /*optional=*/true, "Proof-payload transport format identifier"},
                {RPCResult::Type::BOOL, "mandatory_for_in_scope_spends", "True if in-scope spends require a QSAVE bundle at the tip"},
                {RPCResult::Type::NUM, "max_consensus_bundle_bytes", /*optional=*/true, "Consensus maximum bundle size"},
                {RPCResult::Type::NUM, "max_policy_bundle_bytes", /*optional=*/true, "Policy maximum bundle size"},
                {RPCResult::Type::NUM, "max_consensus_chunk_payload_bytes", /*optional=*/true, "Consensus maximum chunk payload size"},
                {RPCResult::Type::NUM, "max_policy_chunk_payload_bytes", /*optional=*/true, "Policy maximum chunk payload size"},
                {RPCResult::Type::NUM, "max_consensus_spend_chunks_per_tx", /*optional=*/true, "Consensus maximum spend chunks per tx"},
                {RPCResult::Type::NUM, "max_policy_spend_chunks_per_tx", /*optional=*/true, "Policy maximum spend chunks per tx"},
                {RPCResult::Type::NUM, "max_consensus_verify_cost_per_tx", /*optional=*/true, "Consensus verify cost ceiling per tx"},
                {RPCResult::Type::NUM, "max_consensus_verify_cost_per_block", /*optional=*/true, "Consensus verify cost ceiling per block"},
                {RPCResult::Type::NUM, "max_policy_verify_cost_per_tx", /*optional=*/true, "Policy verify cost ceiling per tx"},
                {RPCResult::Type::NUM, "max_policy_verify_cost_per_package", /*optional=*/true, "Policy verify cost ceiling per package"},
                {RPCResult::Type::BOOL, "policy_accepts_qsave_spend", "True if relay policy admits QSAVE spend carriers on this node"},
                {RPCResult::Type::BOOL, "configured", "True if QSAVE is operationally configured on this node (-qsave is not off)"},
                {RPCResult::Type::STR, "mode", "Operational enable mode: \"off\", \"auto\", \"on\", or \"required\""},
                {RPCResult::Type::STR, "profile_name", "Configured QSAVE profile name (empty if none selected)"},
                {RPCResult::Type::BOOL, "advertise_required", "True if this node advertises NODE_QSAVE_REQUIRED"},
                {RPCResult::Type::BOOL, "require_peers", "True if this node requires peers to advertise NODE_QSAVE_REQUIRED"},
                {RPCResult::Type::ARR, "supported_auth_modes", "Auth modes the registered verifiers of the profile's proof systems can prove sound, over all of them (empty if no verifier resolves)",
                    {{RPCResult::Type::STR, "", "auth mode"}}},
                {RPCResult::Type::OBJ, "deployment_profile", /*optional=*/true, "The deployment profile this node enforces (present when a profile with a recovery extension is loaded). Hashes are hex in wire byte order.",
                    {
                        {RPCResult::Type::NUM, "profile_version", "Profile version"},
                        {RPCResult::Type::NUM, "optional_height", "Optional height"},
                        {RPCResult::Type::NUM, "enforcement_height", "Enforcement height"},
                        {RPCResult::Type::NUM, "watermark_cutoff_height", "Height at which advance registration ends (0: no watermark factor in the registry)"},
                        {RPCResult::Type::STR, "scope_mode", "Input scope mode"},
                        {RPCResult::Type::STR_HEX, "deployment_profile_hash", "Hash of the canonical deployment-profile encoding"},
                        {RPCResult::Type::STR_HEX, "post_quantum_native_registry_hash", "Content hash of the native-path registry"},
                        {RPCResult::Type::NUM, "post_quantum_native_registry_entries", "Number of native-path registry entries (0 is valid)"},
                        {RPCResult::Type::STR_HEX, "automatic_factor_registry_hash", "Content hash of the automatic-factor registry"},
                        {RPCResult::Type::STR_HEX, "mandatory_factor_policy_hash", "Content hash of the mandatory-factor policy"},
                        {RPCResult::Type::STR_HEX, "recovery_profile_hash", "Hash of the canonical recovery-profile encoding"},
                        {RPCResult::Type::STR_HEX, "carrier_format_id", "Carrier format id"},
                        {RPCResult::Type::NUM, "maximum_recovery_fee_rate", "Recovery fee-rate cap, satoshis per 1000 weight units"},
                        {RPCResult::Type::NUM, "maximum_recovery_absolute_fee", "Recovery absolute fee cap, satoshis"},
                        {RPCResult::Type::STR_HEX, "consensus_cost_table_id", "Content hash of the cost table"},
                        {RPCResult::Type::STR_HEX, "test_vector_suite_id", "Test-vector suite id"},
                        {RPCResult::Type::STR, "optional_stage_mode", /*optional=*/true, "The optional-stage mode. Present, with the value relay, only when the profile is not in the default mode; it is then part of the encoding the hash is taken over"},
                    }},
                {RPCResult::Type::OBJ, "recovery_template", /*optional=*/true, "What a wallet needs to build the recovery output and entry record of a protective redirection (present when a profile with a recovery extension is loaded). Hex in wire byte order.",
                    {
                        {RPCResult::Type::NUM, "record_version", "Entry-record and recovery-script version"},
                        {RPCResult::Type::STR_HEX, "network_id", "Profile network id"},
                        {RPCResult::Type::STR_HEX, "activation_id", "Profile activation id"},
                        {RPCResult::Type::STR_HEX, "recovery_profile_id", "Recovery profile id"},
                        {RPCResult::Type::STR_HEX, "recovery_policy_id", "Recovery policy id"},
                        {RPCResult::Type::STR_HEX, "recovery_magic", "16-byte recovery-record carrier magic"},
                        {RPCResult::Type::STR_HEX, "governance_limb", /*optional=*/true, "The script bytes of the governance branch of a recovery output (between OP_ELSE and OP_ENDIF), generated from the pool control structure"},
                    }},
                {RPCResult::Type::ARR, "recovery_only_classes", "Script classes of which no verifier of the active profile takes any script (answered from the verifiers; P2PK is one of them, and the auth-mode table permits no mode for it); from the enforcement height a spend of one must take the protective-recovery path (empty if no profile loads)",
                    {{RPCResult::Type::STR, "", "prevout script class name"}}},
                {RPCResult::Type::ARR, "multisig_only_classes", "Script classes of which only an m-of-n multisignature script has a factor path under the active profile; any other script of such a class is recovery only (empty unless the registry in force admits multisignature signer records)",
                    {{RPCResult::Type::STR, "", "prevout script class name"}}},
                {RPCResult::Type::BOOL, "local_services_qsave_required", "True if NODE_QSAVE_REQUIRED is set in this node's advertised local services"},
                {RPCResult::Type::BOOL, "wallet_qsave_available", "True if wallet support is compiled into this node and a wallet loader is present (node-level capability, not a statement about any wallet's keys)"},
                {RPCResult::Type::STR, "disabled_reason", /*optional=*/true, "Why QSAVE is disabled (present only when enabled is false)"},
            }},
        RPCExamples{
            HelpExampleCli("getqsaveinfo", "")
            + HelpExampleRpc("getqsaveinfo", "")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue {
            NodeContext& node = EnsureAnyNodeContext(request.context);
            const ChainstateManager& chainman = EnsureChainman(node);

            QSAVEDeploymentView dep;
            {
                LOCK(cs_main);
                dep = ResolveDeployment(chainman);
            }

            // QSAVE: load the chain's production profile (fail-closed: nullopt off
            // a chain with a pinned profile, e.g. mainnet pre-activation).
            const std::optional<QSAVE::QSAVEProductionProfile> profile =
                QSAVE::LoadQSAVEProfile(chainman.GetParams());
            const bool enabled = profile.has_value() && profile->loaded;

            UniValue obj(UniValue::VOBJ);
            obj.pushKV("enabled", enabled);
            obj.pushKV("optional_spend_active", enabled && dep.optional_active);
            obj.pushKV("mandatory_active", enabled && dep.mandatory_active);
            obj.pushKV("optional_spend_height", dep.optional_height);
            obj.pushKV("mandatory_height", dep.mandatory_height);
            obj.pushKV("current_height", dep.current_height);
            {
                const Consensus::Params& consensus_params = chainman.GetConsensus();
                const Consensus::BIP9Deployment& vb = consensus_params.vDeployments[Consensus::DEPLOYMENT_QSAVE];
                UniValue act(UniValue::VOBJ);
                act.pushKV("mode", node::QSAVEActivationModeName(consensus_params.qsave_activation_mode));
                act.pushKV("status", node::QSAVEActivationStatusName(dep.status));
                act.pushKV("bit", vb.bit);
                act.pushKV("period", (int64_t)vb.period);
                act.pushKV("threshold", (int64_t)vb.threshold);
                // No placeholder verifier exists in the node on any chain.
                act.pushKV("test_doubles", false);
                obj.pushKV("activation", std::move(act));
            }

            bool verifier_available = false;
            if (enabled) {
                obj.pushKV("activation_id", profile->activation_id.GetHex());
                // QSAVE: consensus_domain identity components the wallet needs to
                // derive ppih / QSAVE_SPEND_MAGIC (network_id, canonical_encoding_id,
                // cost_table_id, proof_shape_id). Read-only profile values; same hex
                // convention as activation_id/verifier_id (uint256::GetHex()).
                obj.pushKV("network_id", profile->network_id.GetHex());
                obj.pushKV("canonical_encoding_id", profile->canonical_encoding_id.GetHex());
                obj.pushKV("cost_table_id", profile->cost_table_id.GetHex());
                obj.pushKV("carrier_format_id", profile->carrier_format_id.GetHex());
                if (profile->carrier_kind == QSAVE::CarrierKind::PAIRED_PROOF_TX && profile->pair.has_value()) {
                    obj.pushKV("carrier_kind", "paired_proof_tx");
                    obj.pushKV("pair_carrier_script", HexStr(profile->pair->carrier_script));
                    obj.pushKV("pair_proof_output_script", HexStr(profile->pair->proof_output_script));
                    obj.pushKV("pair_placement",
                               profile->pair->placement == QSAVE::PairPlacement::ANYWHERE_LATER ? "later" : "adjacent");
                } else {
                    obj.pushKV("carrier_kind", "op_return");
                }
                obj.pushKV("optional_stage_mode",
                           profile->optional_stage_mode == QSAVE::OptionalStageMode::RELAY_ONLY_BEFORE_ENFORCEMENT
                               ? "relay" : "consensus");
                obj.pushKV("verifier_cost_table_id", profile->cost_table_id.GetHex());

                {
                    // Every proof system of the profile. A profile has one per
                    // lane (the registered route; one per seed-proof family).
                    // verifier_available: every one of them resolves.
                    verifier_available = !profile->proof_systems.empty();
                    UniValue systems(UniValue::VARR);
                    for (const QSAVE::ProofSystemProfile& each : profile->proof_systems) {
                        UniValue o(UniValue::VOBJ);
                        o.pushKV("proof_system_id", static_cast<int>(each.proof_system_id));
                        o.pushKV("verifier_id", each.verifier_id.GetHex());
                        o.pushKV("proof_shape_id", each.proof_shape_id.GetHex());
                        UniValue each_modes(UniValue::VARR);
                        for (QSAVE::AggregationMode m : each.aggregation_modes) each_modes.push_back(AggregationModeName(m));
                        o.pushKV("aggregation_modes", std::move(each_modes));
                        UniValue each_auth(UniValue::VARR);
                        for (QSAVE::AuthMode m : each.direct_auth_modes) each_auth.push_back(AuthModeName(m));
                        o.pushKV("direct_auth_modes", std::move(each_auth));
                        const bool each_available{QSAVE::GetQSAVEVerifier(each.verifier_id) != nullptr};
                        o.pushKV("verifier_available", each_available);
                        if (!each_available) verifier_available = false;
                        systems.push_back(std::move(o));
                    }
                    obj.pushKV("proof_systems", std::move(systems));
                }
                // The first proof system, as the qsaveprofile peer message
                // names it (node/qsave_peer_profile.h).
                const QSAVE::ProofSystemProfile* ps =
                    profile->proof_systems.empty() ? nullptr : &profile->proof_systems.front();
                if (ps) {
                    obj.pushKV("proof_system_id", (int)ps->proof_system_id);
                    obj.pushKV("verifier_id", ps->verifier_id.GetHex());
                    // QSAVE: proof_shape_id is a per-proof-system identity value and a
                    // consensus_domain component the wallet binds into ppih.
                    obj.pushKV("proof_shape_id", ps->proof_shape_id.GetHex());

                    UniValue modes(UniValue::VARR);
                    for (QSAVE::AggregationMode m : ps->aggregation_modes) {
                        modes.push_back(AggregationModeName(m));
                    }
                    obj.pushKV("aggregation_modes", std::move(modes));
                    obj.pushKV("production_aggregation_required", ps->production_aggregation_required);
                }

                // QSAVE: the "Required RPC Response Fields" stable format/transport
                // identifiers. These are fixed v1 labels for the canonical
                // OP_RETURN spend carrier, the binding header, and the proof-payload
                // transport — not profile-derived (the profile carries the bytes32
                // carrier_format_id; these are the human-readable v1 labels).
                obj.pushKV("carrier", "op_return_qsave_v1");
                obj.pushKV("binding_header", "qsave_binding_v1");
                obj.pushKV("proof_payload_transport", "qsave_proof_payload_v1");

                const QSAVE::QSAVEConsensusLimits& cl = profile->consensus_limits;
                const QSAVE::QSAVEPolicyLimits& pl = profile->policy_limits;
                obj.pushKV("max_consensus_bundle_bytes", (uint64_t)cl.max_bundle_bytes);
                obj.pushKV("max_policy_bundle_bytes", (uint64_t)pl.max_bundle_bytes);
                obj.pushKV("max_consensus_chunk_payload_bytes", (uint64_t)cl.max_chunk_payload_bytes);
                obj.pushKV("max_policy_chunk_payload_bytes", (uint64_t)pl.max_chunk_payload_bytes);
                obj.pushKV("max_consensus_spend_chunks_per_tx", (uint64_t)cl.max_spend_chunks_per_tx);
                obj.pushKV("max_policy_spend_chunks_per_tx", (uint64_t)pl.max_spend_chunks_per_tx);
                obj.pushKV("max_consensus_verify_cost_per_tx", cl.max_verify_cost_per_tx);
                obj.pushKV("max_consensus_verify_cost_per_block", cl.max_verify_cost_per_block);
                obj.pushKV("max_policy_verify_cost_per_tx", pl.max_verify_cost_per_tx);
                obj.pushKV("max_policy_verify_cost_per_package", pl.max_verify_cost_per_package);
            }
            obj.pushKV("verifier_available", verifier_available);
            // QSAVE: in-scope spends are mandatory only once mandatory QSAVE is
            // active AND a verifier is available to discharge the proof obligation.
            obj.pushKV("mandatory_for_in_scope_spends", enabled && dep.mandatory_active && verifier_available);
            // QSAVE: a node accepts relay of QSAVE spend carriers iff a usable
            // profile is loaded (policy ceilings are profile-derived).
            obj.pushKV("policy_accepts_qsave_spend", enabled);

            // QSAVE: operational configuration surfaced from the process-wide
            // QSAVE args (set once at startup; see node/qsave_args.h). These describe
            // how the operator configured QSAVE, independent of whether a profile
            // happened to load for this chain.
            const node::QSAVEArgs& qsave_args = node::GetQSAVEArgs();
            obj.pushKV("configured", qsave_args.mode != node::QSAVEEnableMode::OFF);
            obj.pushKV("mode", QSAVEEnableModeName(qsave_args.mode));
            obj.pushKV("profile_name", qsave_args.profile_name);
            obj.pushKV("advertise_required", qsave_args.advertise_required);
            obj.pushKV("require_peers", qsave_args.require_peers);

            // QSAVE: auth modes the registered verifiers of the profile's
            // proof systems can actually prove sound (the sets profile
            // validation cross-checks), over all the proof systems, each mode
            // once, in the order first met. Empty when no profile / proof
            // system / verifier resolves (fail closed).
            UniValue supported_modes(UniValue::VARR);
            if (enabled) {
                std::vector<QSAVE::AuthMode> seen_modes;
                for (const QSAVE::ProofSystemProfile& each : profile->proof_systems) {
                    const QSAVE::IQSAVEVerifier* v = QSAVE::GetQSAVEVerifier(each.verifier_id);
                    if (v == nullptr) continue;
                    for (QSAVE::AuthMode m : v->SupportedAuthModes()) {
                        if (std::find(seen_modes.begin(), seen_modes.end(), m) != seen_modes.end()) continue;
                        seen_modes.push_back(m);
                        supported_modes.push_back(AuthModeName(m));
                    }
                }
            }
            obj.pushKV("supported_auth_modes", std::move(supported_modes));

            // The classes with no factor path under the loaded profile
            // (recomputed, not declared), as PrevoutScriptTypeName strings.
            // [] when no profile loads.
            UniValue recovery_only(UniValue::VARR);
            if (enabled) {
                for (QSAVE::PrevoutScriptType t : QSAVE::ScriptTypesWithoutFactorPath(*profile)) {
                    recovery_only.push_back(PrevoutScriptTypeName(t));
                }
            }
            obj.pushKV("recovery_only_classes", std::move(recovery_only));
            UniValue multisig_only(UniValue::VARR);
            if (enabled) {
                for (QSAVE::PrevoutScriptType t : QSAVE::ScriptTypesWithMultisigFactorOnly(*profile)) {
                    multisig_only.push_back(PrevoutScriptTypeName(t));
                }
            }
            obj.pushKV("multisig_only_classes", std::move(multisig_only));

            // The deployment profile, so a wallet or
            // an independent generator can compare what it computed against
            // what this node enforces. Wire-order hex (HexStr), the order the
            // hashes are fed to other hashes in.
            if (enabled && profile->recovery.has_value()) {
                const QSAVE::QSAVEDeploymentProfile d = QSAVE::BuildDeploymentProfile(*profile, *profile->recovery);
                UniValue dp(UniValue::VOBJ);
                dp.pushKV("profile_version", d.profile_version);
                dp.pushKV("optional_height", d.optional_height);
                dp.pushKV("enforcement_height", d.enforcement_height);
                dp.pushKV("watermark_cutoff_height", d.watermark_cutoff_height);
                dp.pushKV("scope_mode", "UNIVERSAL_UNMIGRATED");
                dp.pushKV("deployment_profile_hash", HexStr(QSAVE::ComputeDeploymentProfileHash(d)));
                dp.pushKV("post_quantum_native_registry_hash", HexStr(d.post_quantum_native_registry_hash));
                dp.pushKV("post_quantum_native_registry_entries", static_cast<uint64_t>(profile->recovery->native_registry.size()));
                dp.pushKV("automatic_factor_registry_hash", HexStr(d.automatic_factor_registry_hash));
                dp.pushKV("mandatory_factor_policy_hash", HexStr(d.mandatory_factor_policy_hash));
                dp.pushKV("recovery_profile_hash", HexStr(d.recovery_profile_hash));
                dp.pushKV("carrier_format_id", HexStr(d.carrier_format_id));
                dp.pushKV("maximum_recovery_fee_rate", d.maximum_recovery_fee_rate);
                dp.pushKV("maximum_recovery_absolute_fee", d.maximum_recovery_absolute_fee);
                dp.pushKV("consensus_cost_table_id", HexStr(d.consensus_cost_table_id));
                dp.pushKV("test_vector_suite_id", HexStr(d.test_vector_suite_id));
                // Like the encoding: absent in the default mode, so the object
                // is the BIP's sixteen fields there.
                if (d.optional_stage_mode != 0) dp.pushKV("optional_stage_mode", "relay");
                obj.pushKV("deployment_profile", std::move(dp));

                // What a wallet needs to build the recovery output and the
                // entry record of a protective redirection, taken from the
                // profile this node enforces. Wire-order hex.
                const QSAVE::recovery::QSAVERecoveryProfile& rec = *profile->recovery;
                UniValue rt(UniValue::VOBJ);
                rt.pushKV("record_version", static_cast<int>(QSAVE::recovery::RECOVERY_TEMPLATE_RECORD_VERSION));
                rt.pushKV("network_id", HexStr(profile->network_id));
                rt.pushKV("activation_id", HexStr(profile->activation_id));
                rt.pushKV("recovery_profile_id", HexStr(rec.recovery_profile_id));
                rt.pushKV("recovery_policy_id", HexStr(rec.recovery_policy_id));
                rt.pushKV("recovery_magic", HexStr(rec.recovery_magic));
                // Integration (pool line merged): the governance limb of the
                // recovery output's script is generated from the pool control
                // structure and no longer from two fixed key lists. The node
                // hands a wallet the limb's bytes: the script of a recovery
                // output is the fixed pushes, OP_DROP, OP_IF OP_1 OP_ELSE,
                // this limb, OP_ENDIF (recovery/template.cpp). The limb is read
                // out of a script the node builds for an all-zero instance.
                {
                    const QSAVE::recovery::RecoveryScriptMetadata zero_meta{};
                    const CScript full{QSAVE::recovery::BuildRecoveryWitnessScript(zero_meta, rec)};
                    // 3 + 33; 1; 33 + 33; 1; 33 + 33; 1; 33; OP_DROP; OP_IF OP_1 OP_ELSE
                    const size_t prefix{(3 + 33 + 1) + (33 + 33 + 1) + (33 + 33 + 1) + 33 + 1 + 3};
                    if (full.size() > prefix + 1) {
                        rt.pushKV("governance_limb", HexStr(std::span<const unsigned char>{full.data() + prefix, full.size() - prefix - 1}));
                    }
                }
                obj.pushKV("recovery_template", std::move(rt));
            }

            // QSAVE: truth of what this node advertises — read the live local
            // service flags (mirrors getnetworkinfo's connman guard). False when no
            // connman is attached to this RPC context.
            bool local_qsave_required = false;
            if (node.connman) {
                local_qsave_required = (node.connman->GetLocalServices() & NODE_QSAVE_REQUIRED) != 0;
            }
            obj.pushKV("local_services_qsave_required", local_qsave_required);

            // QSAVE: node-level compiled wallet capability — wallet support
            // is built in (ENABLE_WALLET) AND a wallet loader is attached. Not a claim
            // about any loaded wallet's keys or QSAVE records.
            bool wallet_qsave_available = false;
#ifdef ENABLE_WALLET
            wallet_qsave_available = (node.wallet_loader != nullptr);
#endif
            obj.pushKV("wallet_qsave_available", wallet_qsave_available);

            // QSAVE: explain why QSAVE is disabled when disabled (fail closed).
            if (!enabled) {
                const char* reason = nullptr;
                if (qsave_args.mode == node::QSAVEEnableMode::OFF) {
                    reason = "qsave mode is off";
                } else if (!profile.has_value()) {
                    reason = "no QSAVE profile pinned for this chain";
                } else {
                    reason = "QSAVE profile failed to load (fail closed)";
                }
                obj.pushKV("disabled_reason", reason);
            }
            return obj;
        },
    };
}

static RPCMethod getqsaveutxostatus()
{
    return RPCMethod{
        "getqsaveutxostatus",
        "Returns QSAVE scope classification for an unspent transaction output.\n"
        "Reports whether the UTXO is in QSAVE scope (every spendable UTXO except\n"
        "provably-unspendable outputs is in scope after mandatory activation; the QSAVE protocol specification,\n"
        "\"In-Scope Outputs\"), its consensus prevout script type, and the direct\n"
        "authorization modes permitted for it (the QSAVE protocol specification, \"Script Type Authorization Table\").\n"
        "This is node-level scope classification; wallet proof-readiness is reported by\n"
        "the wallet (listunspent / getaddressinfo).\n",
        {
            {"txid", RPCArg::Type::STR, RPCArg::Optional::NO, "The transaction id"},
            {"n", RPCArg::Type::NUM, RPCArg::Optional::NO, "vout number"},
            {"include_mempool", RPCArg::Type::BOOL, RPCArg::Default{true}, "Whether to include the mempool"},
        },
        {
            RPCResult{"If the UTXO was not found", RPCResult::Type::NONE, "", ""},
            RPCResult{"Otherwise", RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::STR_HEX, "txid", "The transaction id"},
                {RPCResult::Type::NUM, "vout", "The vout index"},
                {RPCResult::Type::STR_AMOUNT, "value", "The output value in " + CURRENCY_UNIT},
                {RPCResult::Type::STR_HEX, "scriptPubKey", "The raw output script bytes, hex-encoded"},
                {RPCResult::Type::STR, "prevout_script_type", "QSAVE consensus prevout script type"},
                {RPCResult::Type::BOOL, "in_scope", "True if the UTXO is in QSAVE scope"},
                {RPCResult::Type::ARR, "permitted_auth_modes", "Direct authorization modes permitted for this UTXO",
                    {{RPCResult::Type::STR, "", "auth mode"}}},
                {RPCResult::Type::BOOL, "p2sh_auth_modes_ambiguous", "True for a bare P2SH UTXO: the exact permitted_auth_modes depend on the redeem script revealed at spend time, so the union of nested possibilities is reported"},
                {RPCResult::Type::STR, "factor_path", /*optional=*/true, "What the verifiers of the active profile take of this output (present when a profile is loaded and the output is in scope): \"single_key\" (a second factor exists for it), \"multisig_only\" (only if its script is an m-of-n multisignature script), \"depends_on_redeem_script\" (a P2SH output: a nested P2WPKH has one, another redeem script has one only as far as multisig_only_classes says), or \"none\". permitted_auth_modes is the auth-mode table and says less: it lists the modes a claim for the class may name under some proof system (none for P2PK), not what a verifier of this profile takes. factor_path is answered for the script class: \"single_key\" does not say that a registration is anchored for this output, that its owner holds a seed the seed proof takes, that a P2PKH output's key is compressed, or that a P2TR output has no script tree"},
                {RPCResult::Type::BOOL, "recovery_only", /*optional=*/true, "True when factor_path is \"none\": from the enforcement height a spend of this output can only go to protective recovery"},
            }},
        },
        RPCExamples{
            HelpExampleCli("getqsaveutxostatus", "\"txid\" 0")
            + HelpExampleRpc("getqsaveutxostatus", "\"txid\", 0")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue {
            NodeContext& node = EnsureAnyNodeContext(request.context);
            ChainstateManager& chainman = EnsureChainman(node);
            LOCK(cs_main);

            auto hash{Txid::FromUint256(ParseHashV(request.params[0], "txid"))};
            COutPoint out{hash, request.params[1].getInt<uint32_t>()};
            bool fMempool = request.params[2].isNull() ? true : request.params[2].get_bool();

            Chainstate& active_chainstate = chainman.ActiveChainstate();
            CCoinsViewCache* coins_view = &active_chainstate.CoinsTip();

            std::optional<Coin> coin;
            if (fMempool) {
                const CTxMemPool& mempool = EnsureMemPool(node);
                LOCK(mempool.cs);
                CCoinsViewMemPool view(coins_view, mempool);
                if (!mempool.isSpent(out)) coin = view.GetCoin(out);
            } else {
                coin = coins_view->GetCoin(out);
            }
            if (!coin) return UniValue::VNULL;

            // QSAVE: classify the spent output. ClassifyPrevout disambiguates
            // nested P2SH by inspecting the spending input's scriptSig; we have no
            // spending input here, so a dummy CTxIn yields the base classification
            // (nested-P2SH refinement is a spend-time consensus detail).
            const CTxIn dummy_in;
            const QSAVE::PrevoutScriptType type = QSAVE::ClassifyPrevout(coin->out, dummy_in);
            const bool in_scope = (type != QSAVE::PrevoutScriptType::PROVABLY_UNSPENDABLE);

            UniValue obj(UniValue::VOBJ);
            obj.pushKV("txid", hash.GetHex());
            obj.pushKV("vout", request.params[1].getInt<uint32_t>());
            obj.pushKV("value", ValueFromAmount(coin->out.nValue));
            obj.pushKV("scriptPubKey", HexStr(coin->out.scriptPubKey));
            obj.pushKV("prevout_script_type", PrevoutScriptTypeName(type));
            obj.pushKV("in_scope", in_scope);
            // QSAVE: a bare P2SH scriptPubKey is ambiguous from the
            // UTXO alone — it can be P2SH-P2WPKH (HD_WALLET_ROOT/ACCOUNT_ROOT) or
            // P2SH-P2WSH / legacy (SCRIPT_POLICY_ROOT). Classifying it with a dummy
            // (empty) scriptSig collapses it to the base type, so reporting that
            // type's single mode would be misleading. Report the UNION of the
            // nested possibilities and flag the ambiguity; the exact mode is fixed
            // by the redeem script revealed at spend time.
            const bool p2sh_ambiguous = coin->out.scriptPubKey.IsPayToScriptHash();
            UniValue modes(UniValue::VARR);
            if (p2sh_ambiguous) {
                for (QSAVE::AuthMode m : {QSAVE::AuthMode::HD_WALLET_ROOT,
                                          QSAVE::AuthMode::ACCOUNT_ROOT,
                                          QSAVE::AuthMode::SCRIPT_POLICY_ROOT}) {
                    modes.push_back(AuthModeName(m));
                }
            } else {
                for (QSAVE::AuthMode m : PermittedAuthModes(type)) modes.push_back(AuthModeName(m));
            }
            obj.pushKV("permitted_auth_modes", std::move(modes));
            obj.pushKV("p2sh_auth_modes_ambiguous", p2sh_ambiguous);
            // What the loaded verifiers take of it (profile.h DeclaredFactorPath).
            const std::optional<QSAVE::QSAVEProductionProfile> profile = QSAVE::LoadQSAVEProfile(chainman.GetParams());
            if (in_scope && profile.has_value() && profile->loaded) {
                const char* path = p2sh_ambiguous ? "depends_on_redeem_script" : FactorPathName(QSAVE::DeclaredFactorPath(*profile, type));
                obj.pushKV("factor_path", path);
                obj.pushKV("recovery_only", std::string{path} == "none");
            }
            return obj;
        },
    };
}

static RPCMethod decodeqsavebundle()
{
    return RPCMethod{
        "decodeqsavebundle",
        "Decode the QSAVE bundle a raw transaction carries.\n"
        "Reads the carrier of the active profile with the consensus recognisers (the OP_RETURN\n"
        "carrier outputs, or the witness of the paired proof transaction), reassembles the\n"
        "bundle, and returns its structured fields. Does NOT verify proofs or claim coverage;\n"
        "use verifyqsavebundle for that.\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The raw transaction hex"},
            {"proof_hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Paired carrier only: the proof transaction of the transaction"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::BOOL, "carrier_present", "True if a QSAVE spend carrier was found"},
                {RPCResult::Type::NUM, "carrier_output_count", "Number of QSAVE spend-carrier outputs found"},
                {RPCResult::Type::STR, "carrier_kind", /*optional=*/true, "op_return or paired_proof_tx"},
                {RPCResult::Type::NUM, "chunk_count", /*optional=*/true, "Number of chunks read (carrier outputs, or witness items of the proof transaction)"},
                {RPCResult::Type::OBJ, "bundle", /*optional=*/true, "The decoded bundle (present only when carrier_present and decodable)", {
                    {RPCResult::Type::ELISION, "", ""},
                }},
                {RPCResult::Type::STR, "error", /*optional=*/true, "Decode error reason if the carrier is present but malformed"},
            }},
        RPCExamples{
            HelpExampleCli("decodeqsavebundle", "\"hexstring\"")
            + HelpExampleRpc("decodeqsavebundle", "\"hexstring\"")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue {
            const ChainstateManager& chainman = EnsureAnyChainman(request.context);

            CMutableTransaction mtx;
            if (!DecodeHexTx(mtx, request.params[0].get_str())) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
            }
            const CTransaction tx(std::move(mtx));

            // QSAVE: the spend magic is profile-derived; without a loaded profile
            // there is no reserved carrier namespace, so report no carrier.
            const std::optional<QSAVE::QSAVEProductionProfile> profile =
                QSAVE::LoadQSAVEProfile(chainman.GetParams());

            UniValue obj(UniValue::VOBJ);
            if (!profile.has_value() || !profile->loaded) {
                obj.pushKV("carrier_present", false);
                obj.pushKV("carrier_output_count", 0);
                obj.pushKV("error", "no QSAVE profile loaded for this chain");
                return obj;
            }

            std::optional<CTransaction> proof_tx;
            if (!request.params[1].isNull()) {
                CMutableTransaction proof_mtx;
                if (!DecodeHexTx(proof_mtx, request.params[1].get_str())) {
                    throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "proof TX decode failed");
                }
                proof_tx.emplace(std::move(proof_mtx));
            }
            const bool pair_kind{profile->carrier_kind == QSAVE::CarrierKind::PAIRED_PROOF_TX};
            obj.pushKV("carrier_kind", pair_kind ? "paired_proof_tx" : "op_return");

            // The carrier interface: the consensus recognisers, not a lenient
            // extraction. A transaction that consensus would refuse for its
            // carrier is reported with that reason.
            const char* reason = nullptr;
            QSAVE::CarriedChunks carried;
            if (!QSAVE::ReadCarriedChunks(tx, proof_tx ? &*proof_tx : nullptr, *profile, carried, reason)) {
                obj.pushKV("carrier_present", true);
                obj.pushKV("carrier_output_count", 0);
                obj.pushKV("error", reason ? reason : QSAVE::errors::MALFORMED_QSAVE_CARRIER);
                return obj;
            }
            obj.pushKV("carrier_present", carried.carrier_outputs != 0);
            obj.pushKV("carrier_output_count", (int)carried.carrier_outputs);
            if (carried.carrier_outputs == 0) return obj;
            if (!carried.chunks_read) {
                obj.pushKV("error", QSAVE::errors::QSAVE_PAIR_PROOF_TX_MISSING);
                return obj;
            }
            const std::vector<QSAVE::QSAVECarrier>& carriers = carried.chunks;
            obj.pushKV("chunk_count", (int)carriers.size());

            QSAVE::QSAVEBundle bundle;
            if (!QSAVE::EnforceSingleLogicalBundle(carriers, reason) ||
                !QSAVE::ParseCanonicalQSAVEBundle(carriers, bundle, reason)) {
                obj.pushKV("error", reason ? reason : QSAVE::errors::MALFORMED_QSAVE_BUNDLE);
                return obj;
            }
            obj.pushKV("bundle", BundleToUniv(bundle));
            return obj;
        },
    };
}

static RPCMethod verifyqsavebundle()
{
    return RPCMethod{
        "verifyqsavebundle",
        "Verify the QSAVE second-factor bundle of a raw transaction against this node's\n"
        "UTXO view and active QSAVE profile (local verification).\n"
        "Runs the consensus two-phase pipeline at the next-block height: Phase A\n"
        "(structure, claim coverage, carrier layout, cost) then Phase B (qsave_message\n"
        "derivation, script-witness cross-check, aggregate proof verification). Returns\n"
        "the precise QSAVE rejection reason on failure (same strings as testmempoolaccept).\n"
        "On chains/states where no QSAVE verifier is registered, an in-scope mandatory\n"
        "spend fails closed.\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The raw transaction hex"},
            {"proof_hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Paired carrier only: the proof transaction of the transaction"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::BOOL, "valid", "True if the bundle passed both phases (or no QSAVE obligation applies)"},
                {RPCResult::Type::BOOL, "enabled", "True if a QSAVE production profile is loaded for this chain"},
                {RPCResult::Type::BOOL, "optional_active", "True if the optional QSAVE stage is active at the target height"},
                {RPCResult::Type::BOOL, "mandatory_active", "True if mandatory QSAVE is active at the target height"},
                {RPCResult::Type::NUM, "computed_cost", /*optional=*/true, "Aggregate verifier cost computed in Phase A"},
                {RPCResult::Type::STR, "reject_reason", /*optional=*/true, "QSAVE rejection reason if invalid"},
            }},
        RPCExamples{
            HelpExampleCli("verifyqsavebundle", "\"hexstring\"")
            + HelpExampleRpc("verifyqsavebundle", "\"hexstring\"")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue {
            NodeContext& node = EnsureAnyNodeContext(request.context);
            ChainstateManager& chainman = EnsureChainman(node);

            CMutableTransaction mtx;
            if (!DecodeHexTx(mtx, request.params[0].get_str())) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
            }
            const CTransaction tx(std::move(mtx));
            std::optional<CTransaction> proof_tx;
            if (!request.params[1].isNull()) {
                CMutableTransaction proof_mtx;
                if (!DecodeHexTx(proof_mtx, request.params[1].get_str())) {
                    throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "proof TX decode failed");
                }
                proof_tx.emplace(std::move(proof_mtx));
            }

            const std::optional<QSAVE::QSAVEProductionProfile> profile =
                QSAVE::LoadQSAVEProfile(chainman.GetParams());
            const bool enabled = profile.has_value() && profile->loaded;

            UniValue obj(UniValue::VOBJ);
            obj.pushKV("enabled", enabled);
            if (!enabled) {
                // QSAVE: no profile -> no QSAVE obligation, nothing to verify.
                obj.pushKV("valid", true);
                obj.pushKV("optional_active", false);
                obj.pushKV("mandatory_active", false);
                return obj;
            }

            LOCK(cs_main);
            Chainstate& active_chainstate = chainman.ActiveChainstate();
            const CCoinsViewCache& view = active_chainstate.CoinsTip();
            const CBlockIndex* tip = chainman.ActiveChain().Tip();

            // QSAVE: validate against the next-block height (tip+1),
            // keyed off the CONSENSUS params heights — the SAME source that mempool/
            // block validation and getqsaveinfo use. The profile's own
            // qsave_*_height fields are pinned sentinels on regtest, NOT updated by
            // the -qsaveoptionalheight/-qsavemandatoryheight overrides, and are not
            // read here. Mirror validation.cpp's gate.
            const int target_height = (tip ? tip->nHeight : -1) + 1;
            // QSAVE: the one stage gate, for the block after the tip.
            const QSAVE::DeploymentState dep{QSAVEActivationAfter(tip, chainman).stage};
            obj.pushKV("optional_active", dep.optional_active);
            obj.pushKV("mandatory_active", dep.mandatory_active);

            // QSAVE: Phase A — structure + cost (never invokes the verifier).
            TxValidationState state;
            std::optional<QSAVE::PendingVerify> job;
            int64_t cost = 0;
            // The same carrier interface as block and mempool validation: under
            // the paired carrier the bundle is read from the proof transaction.
            // The same chain context too (validation.cpp, mempool acceptance):
            // the pool state, the registry in force and this chainstate's
            // anchor index. Without it Phase A cannot look a registered
            // record up and refuses every bundle of the registered lane.
            // Read only: Phase A reads through these pointers and writes nothing.
            QSAVE::ChainContext qsave_chain_ctx;
            qsave_chain_ctx.pool_state = &active_chainstate.CoinsDB().QsavePoolState();
            qsave_chain_ctx.lane = QSAVE::registered::LaneContext{
                QSAVE::registered::ActiveRegistry(chainman.GetParams().GetChainType()),
                &active_chainstate.CoinsDB().QsaveAnchors()};
            if (!QSAVE::CheckQSAVEStructureAndCost(tx, view, target_height, dep, *profile, state, job, cost,
                                                   proof_tx ? &*proof_tx : nullptr, &qsave_chain_ctx)) {
                obj.pushKV("valid", false);
                obj.pushKV("reject_reason", state.GetRejectReason());
                return obj;
            }
            obj.pushKV("computed_cost", cost);

            // QSAVE: Phase B — proof verification, only if Phase A emitted a job.
            if (job.has_value()) {
                if (!QSAVE::VerifyQSAVEProofs(*job, tx, *profile,
                                              QSAVE::GetGlobalQSAVEVerifierRegistry(), state)) {
                    obj.pushKV("valid", false);
                    obj.pushKV("reject_reason", state.GetRejectReason());
                    return obj;
                }
            }
            obj.pushKV("valid", true);
            return obj;
        },
    };
}

// QSAVE integration: the node-side half of building a spend that carries a
// second factor made elsewhere (a registered-route signature, a seed proof).
// The factor maker needs the exact messages the node will check the factor
// against, and afterwards the bundle and carrier around the factor bytes. Both
// come from the profile the node enforces. No secret passes through this RPC.
//
// One claim per input, auth mode HD_WALLET_ROOT, one descriptor per claim, one
// proof payload per descriptor. A single-input spend is PER_TRANSACTION; a
// spend of several inputs is PER_AUTH_GROUP and needs a proof system that
// lists that mode.
static RPCMethod createqsavefactorspend()
{
    return RPCMethod{
        "createqsavefactorspend",
        "Build the QSAVE bundle of a spend whose second factors are supplied by the caller, one per input.\n"
        "Called without 'factors' it returns, for each input, the transaction message and the proof public\n"
        "inputs hash the factor must be made over. Called with 'factors' it returns the transaction with its\n"
        "carrier and, under the paired carrier, the witness of the proof transaction. The transaction must\n"
        "not change between the two calls. Sign it afterwards (a P2SH-P2WPKH input must already have its\n"
        "redeem script in scriptSig: that is how its type is recognised).\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The transaction, without carrier outputs"},
            {"prevouts", RPCArg::Type::ARR, RPCArg::Optional::NO, "The output spent by each input, in input order",
                {
                    {"", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "",
                        {
                            {"amount_sat", RPCArg::Type::NUM, RPCArg::Optional::NO, "Amount in satoshis"},
                            {"scriptpubkey", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "scriptPubKey (hex)"},
                        }},
                }},
            {"proof_system_id", RPCArg::Type::NUM, RPCArg::Optional::NO, "The proof system (lane) of the loaded profile the factors belong to"},
            {"commitments", RPCArg::Type::ARR, RPCArg::Optional::NO, "The commitment each input's claim names (32 bytes, hex, as serialized), in input order",
                {{"", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "commitment_id"}}},
            {"factors", RPCArg::Type::ARR, RPCArg::Default{UniValue::VARR}, "The factor bytes for each input, in input order. Omit to get the messages only.",
                {{"", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "factor bytes"}}},
            {"claim_inputs", RPCArg::Type::ARR, RPCArg::Default{UniValue::VARR}, "The inputs that carry a factor, ascending. Omit (or give none) for every input. Given, 'commitments' and 'factors' have one entry for each of these inputs, in this order, and the other inputs get no claim: for the fee-only inputs of a transfer to recovery, whose other inputs are factorless.",
                {{"", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "input index"}}},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::ARR, "messages", "The per-input transaction message, in input order",
                    {{RPCResult::Type::STR_HEX, "", "32 bytes, as serialized"}}},
                {RPCResult::Type::ARR, "proof_public_inputs_hashes", "The proof public inputs hash of each input's descriptor",
                    {{RPCResult::Type::STR_HEX, "", "32 bytes, as serialized"}}},
                {RPCResult::Type::ARR, "script_types", "The script type claimed for each input",
                    {{RPCResult::Type::STR, "", "A prevout script type"}}},
                {RPCResult::Type::ARR, "proof_shape_ids", "The proof shape id of the proof system (one per input, all equal)",
                    {{RPCResult::Type::STR_HEX, "", "32 bytes, as serialized"}}},
                {RPCResult::Type::STR_HEX, "hex", /*optional=*/true, "With factors, or under the paired carrier: the transaction with its carrier output(s), scripts unchanged. Under the paired carrier the messages bind this transaction's txid: sign it, then ask again with the signed transaction"},
                {RPCResult::Type::NUM, "carrier_outputs", /*optional=*/true, "With factors: number of carrier outputs appended"},
                {RPCResult::Type::ARR, "proof_witness", /*optional=*/true, "With factors, paired carrier only: the proof transaction's witness stack",
                    {{RPCResult::Type::STR_HEX, "", "A witness stack item"}}},
            }},
        RPCExamples{HelpExampleCli("createqsavefactorspend", "\"hex\" '[{\"amount_sat\":100000000,\"scriptpubkey\":\"0014...\"}]' 8 '[\"<commitment>\"]'")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue {
            ChainstateManager& chainman = EnsureAnyChainman(request.context);
            const std::optional<QSAVE::QSAVEProductionProfile> profile = QSAVE::LoadQSAVEProfile(chainman.GetParams());
            if (!profile.has_value() || !profile->loaded) {
                throw JSONRPCError(RPC_MISC_ERROR, "QSAVE profile not loaded for this chain");
            }
            const int lane_int{request.params[2].getInt<int>()};
            if (lane_int < 0 || lane_int > 0xffff) throw JSONRPCError(RPC_INVALID_PARAMETER, "proof_system_id out of range");
            const uint16_t lane{static_cast<uint16_t>(lane_int)};
            const QSAVE::ProofSystemProfile* ps = profile->FindProofSystem(lane);
            if (ps == nullptr) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("the loaded profile has no proof system %u", lane));
            }
            if (std::find(ps->direct_auth_modes.begin(), ps->direct_auth_modes.end(), QSAVE::AuthMode::HD_WALLET_ROOT) == ps->direct_auth_modes.end()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "the proof system does not declare HD_WALLET_ROOT");
            }

            CMutableTransaction mtx;
            if (!DecodeHexTx(mtx, request.params[0].get_str())) {
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
            }
            const UniValue& prevouts = request.params[1].get_array();
            const UniValue& commitments = request.params[3].get_array();
            // The inputs that take a claim: every input, or the ones named.
            std::vector<size_t> claim_inputs;
            if (!request.params[5].isNull() && request.params[5].get_array().size() > 0) {
                for (const UniValue& v : request.params[5].get_array().getValues()) {
                    const int64_t idx = v.getInt<int64_t>();
                    if (idx < 0 || static_cast<uint64_t>(idx) >= mtx.vin.size() ||
                        (!claim_inputs.empty() && static_cast<size_t>(idx) <= claim_inputs.back())) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "claim_inputs must be input indexes of the transaction, ascending, each once");
                    }
                    claim_inputs.push_back(static_cast<size_t>(idx));
                }
            } else {
                for (size_t i = 0; i < mtx.vin.size(); ++i) claim_inputs.push_back(i);
            }
            if (mtx.vin.empty() || prevouts.size() != mtx.vin.size() || commitments.size() != claim_inputs.size()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "prevouts must have one entry per input, and commitments one per input that takes a claim");
            }
            const bool have_factors{!request.params[4].isNull() && request.params[4].get_array().size() > 0};
            if (have_factors && request.params[4].get_array().size() != claim_inputs.size()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "factors must have one entry per input that takes a claim");
            }
            const QSAVE::AggregationMode mode{claim_inputs.size() == 1 ? QSAVE::AggregationMode::PER_TRANSACTION
                                                                       : QSAVE::AggregationMode::PER_AUTH_GROUP};
            if (std::find(ps->aggregation_modes.begin(), ps->aggregation_modes.end(), mode) == ps->aggregation_modes.end()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "the proof system does not allow one factor per input for this number of inputs");
            }
            std::vector<CTxOut> spent;
            for (size_t i = 0; i < prevouts.size(); ++i) {
                const UniValue& p = prevouts[i].get_obj();
                const int64_t amount = p.find_value("amount_sat").getInt<int64_t>();
                if (amount <= 0 || !MoneyRange(amount)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "amount_sat out of range");
                }
                const std::vector<unsigned char> spk = ParseHexV(p.find_value("scriptpubkey"), "scriptpubkey");
                spent.emplace_back(amount, CScript(spk.begin(), spk.end()));
            }

            const bool pair_carrier =
                profile->carrier_kind == QSAVE::CarrierKind::PAIRED_PROOF_TX && profile->pair.has_value();
            // The carrier output is appended unless the transaction already
            // ends with it. Under the pair the message
            // binds the spend's txid, so a legacy (scriptSig) spend is signed
            // with its carrier output in place and then given here again; the
            // messages are those of that exact transaction.
            if (pair_carrier && (mtx.vout.empty() || mtx.vout.back().nValue != 0 ||
                                 mtx.vout.back().scriptPubKey != profile->pair->carrier_script)) {
                mtx.vout.emplace_back(0, profile->pair->carrier_script);
            }
            const std::shared_ptr<const QSAVE::registered::Registry> qsave_lane_registry =
                QSAVE::registered::ActiveRegistry(chainman.GetParams().GetChainType());

            UniValue types_json(UniValue::VARR);
            std::vector<QSAVE::QSAVEClaim> claims;
            for (size_t k = 0; k < claim_inputs.size(); ++k) {
                const size_t i = claim_inputs[k];
                const QSAVE::PrevoutScriptType type = QSAVE::ClassifyPrevout(spent[i], mtx.vin[i]);
                // The multisignature factor: in the registered lane, under a registry
                // that admits multisignature signer records, a P2WSH or legacy
                // P2SH input takes an HD_WALLET_ROOT claim (verify.cpp, the
                // lane's one more row). Its script must already be in the
                // skeleton (last witness item, or last scriptSig push): the
                // claim asserts the script's hash.
                const bool lane_multisig_input = lane == QSAVE::registered::REGISTERED_LANE_PROOF_SYSTEM_ID &&
                                                 QSAVE::registered::IsLaneMultisigType(type) && qsave_lane_registry != nullptr &&
                                                 QSAVE::registered::RegistryAdmitsMultisig(*qsave_lane_registry);
                if (!lane_multisig_input && !QSAVE::ValidateAuthModeForScriptType(type, QSAVE::AuthMode::HD_WALLET_ROOT)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("input %u (%s) takes no HD_WALLET_ROOT claim", i, PrevoutScriptTypeName(type)));
                }
                types_json.push_back(PrevoutScriptTypeName(type));
                const std::vector<unsigned char> cbytes = ParseHexV(commitments[k], "commitment");
                if (cbytes.size() != 32) throw JSONRPCError(RPC_INVALID_PARAMETER, "a commitment must be 32 bytes");
                QSAVE::QSAVEClaim claim;
                claim.input_index = static_cast<uint32_t>(i);
                claim.prevout = mtx.vin[i].prevout;
                claim.prevout_script_type = type;
                claim.auth_mode = QSAVE::AuthMode::HD_WALLET_ROOT;
                claim.commitment_id = uint256{std::span<const unsigned char>{cbytes}};
                claim.policy_id = uint256{};
                claim.proof_descriptor_index = static_cast<uint32_t>(k);
                claim.aggregate_claim_index = 0;
                claim.claim_metadata_hash = QSAVE::EmptyClaimMetadataHash();
                if (lane_multisig_input) {
                    claim.script_matching.present = true;
                    if (type == QSAVE::PrevoutScriptType::P2WSH) {
                        if (mtx.vin[i].scriptWitness.stack.empty()) {
                            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("input %u: the witness script must be the last witness item of the skeleton", i));
                        }
                        const std::vector<unsigned char>& script = mtx.vin[i].scriptWitness.stack.back();
                        CSHA256().Write(script.data(), script.size()).Finalize(claim.script_matching.script_hash.begin());
                    } else {
                        std::vector<unsigned char> redeem;
                        opcodetype op;
                        CScript::const_iterator it = mtx.vin[i].scriptSig.begin();
                        while (it < mtx.vin[i].scriptSig.end()) {
                            if (!mtx.vin[i].scriptSig.GetOp(it, op, redeem)) {
                                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("input %u: scriptSig does not parse", i));
                            }
                        }
                        if (redeem.empty()) {
                            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("input %u: the redeem script must be the last push of the skeleton's scriptSig", i));
                        }
                        const uint160 h = Hash160(redeem);
                        std::copy(h.begin(), h.end(), claim.script_matching.script_hash.begin());
                    }
                }
                claims.push_back(claim);
            }

            const CTransaction skel_tx{mtx};
            const QSAVE::QSAVETransactionView view = QSAVE::BuildQSAVETransactionView(
                skel_tx, lane, profile->activation_id,
                QSAVE::QSAVEBindingHeader{}, QSAVE::QSAVETransportHeader{}, profile->spend_magic);
            const std::vector<uint256> messages = QSAVE::ComputeQSAVEMessages(
                view, skel_tx, spent, claims,
                QSAVE::ConsensusDomain(profile->network_id, profile->activation_id,
                                       profile->canonical_encoding_id, profile->carrier_format_id,
                                       profile->cost_table_id),
                profile->network_id, profile->activation_id, /*bundle_version=*/1, lane, mode,
                QSAVE::SpendTxidBindingForCarrier(profile->carrier_kind));

            UniValue obj(UniValue::VOBJ);
            UniValue messages_json(UniValue::VARR), ppih_json(UniValue::VARR), shapes_json(UniValue::VARR);
            std::vector<QSAVE::QSAVEProofDescriptor> descriptors;
            const uint256 apr = QSAVE::DirectStarkAuthorizationProofsRoot();
            for (uint32_t k = 0; k < claims.size(); ++k) {
                const std::vector<QSAVE::QSAVEClaim> one_claim{claims[k]};
                const std::vector<uint256> one_message{messages[k]};
                QSAVE::QSAVEProofDescriptor desc;
                desc.proof_payload_index = k;
                desc.aggregation_mode = mode;
                desc.first_claim_index = k;
                desc.claim_count = 1;
                desc.claims_root = QSAVE::ClaimsRoot(one_claim);
                desc.qsave_messages_root = QSAVE::QsaveMessagesRoot(one_message);
                desc.verifier_id = ps->verifier_id;
                desc.proof_shape_id = ps->proof_shape_id;
                desc.proof_public_inputs_hash = QSAVE::ProofPublicInputsHash(
                    profile->network_id, profile->activation_id, lane, ps->verifier_id, ps->proof_shape_id, mode,
                    /*first_claim_index=*/k, /*claim_count=*/1, desc.claims_root, desc.qsave_messages_root, apr,
                    QSAVE::DirectAuthorizationPublicInputsRoot(one_claim));
                messages_json.push_back(HexStr(messages[k]));
                ppih_json.push_back(HexStr(desc.proof_public_inputs_hash));
                shapes_json.push_back(HexStr(ps->proof_shape_id));
                descriptors.push_back(desc);
            }
            obj.pushKV("messages", std::move(messages_json));
            obj.pushKV("proof_public_inputs_hashes", std::move(ppih_json));
            obj.pushKV("script_types", std::move(types_json));
            obj.pushKV("proof_shape_ids", std::move(shapes_json));
            if (!have_factors) {
                if (pair_carrier) obj.pushKV("hex", EncodeHexTx(CTransaction{mtx}));
                return obj;
            }

            QSAVE::QSAVEBundle bundle;
            bundle.version = 1;
            bundle.proof_system_id = lane;
            bundle.activation_id = profile->activation_id;
            bundle.aggregation_mode = mode;
            bundle.claims = claims;
            bundle.proof_descriptors = descriptors;
            for (size_t k = 0; k < claim_inputs.size(); ++k) {
                bundle.proofs.push_back(ParseHexV(request.params[4].get_array()[k], "factor"));
            }
            bundle.metadata = {};
            bundle.binding_header.claims_root = QSAVE::BindingClaimsRoot(bundle.claims);
            bundle.binding_header.proof_descriptor_root = QSAVE::ProofDescriptorRoot(bundle.proof_descriptors);
            bundle.binding_header.metadata_hash = QSAVE::BundleMetadataHash(bundle.metadata);
            bundle.binding_header.binding_flags = 0;

            const char* enc_reason = nullptr;
            int carrier_outputs{0};
            if (pair_carrier) {
                std::vector<std::vector<unsigned char>> pair_stack;
                if (!QSAVE::BuildPairWitnessStack(bundle, profile->spend_magic, profile->consensus_limits, pair_stack, enc_reason)) {
                    throw JSONRPCError(RPC_MISC_ERROR, std::string("QSAVE pair witness encode failed: ") + (enc_reason ? enc_reason : "?"));
                }
                UniValue stack_json(UniValue::VARR);
                for (const auto& item : pair_stack) stack_json.push_back(HexStr(item));
                obj.pushKV("proof_witness", std::move(stack_json));
                carrier_outputs = 1;
            } else {
                std::vector<CTxOut> carriers;
                if (!QSAVE::BuildQSAVECarrierOutputs(bundle, profile->spend_magic,
                                                     static_cast<uint32_t>(mtx.vout.size()),
                                                     profile->consensus_limits, carriers, enc_reason)) {
                    throw JSONRPCError(RPC_MISC_ERROR, std::string("QSAVE carrier encode failed: ") + (enc_reason ? enc_reason : "?"));
                }
                for (const CTxOut& c : carriers) mtx.vout.push_back(c);
                carrier_outputs = static_cast<int>(carriers.size());
            }
            obj.pushKV("hex", EncodeHexTx(CTransaction{mtx}));
            obj.pushKV("carrier_outputs", carrier_outputs);
            return obj;
        },
    };
}

// QSAVE (registered route): read-only view of the anchor index, for operators
// and tests. Reports the registry in force, the table marker, and (if a record
// is given) whether that record is anchored and where.
static RPCMethod getqsaveanchor()
{
    return RPCMethod{
        "getqsaveanchor",
        "Returns the state of the QSAVE registered-route anchor index, and the anchor of one record if given.\n",
        {
            {"record", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "A 68-byte or 80-byte QD4 record"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::BOOL, "registry_in_force", "Whether a registered-route registry is in force on this chain"},
                {RPCResult::Type::STR_HEX, "registry_hash", /*optional=*/true, "The hash of the registry in force"},
                {RPCResult::Type::NUM, "cutoff_height", /*optional=*/true, "The height at which advance registration ends under the registry"},
                {RPCResult::Type::BOOL, "cutoff_inclusive", /*optional=*/true, "Whether a record at the height at which advance registration ends is within advance registration"},
                {RPCResult::Type::STR_HEX, "marker_registry_hash", /*optional=*/true, "The registry hash the table on disk was built for"},
                {RPCResult::Type::NUM, "marker_from_height", /*optional=*/true, "The height the table on disk is complete from"},
                {RPCResult::Type::NUM, "pending_changes", "Index changes not yet written to disk"},
                {RPCResult::Type::NUM, "records_on_disk", "Anchor entries in the chainstate database"},
                {RPCResult::Type::STR_HEX, "record_id", /*optional=*/true, "TH(\"QD4/v1/record\", record)"},
                {RPCResult::Type::BOOL, "structure_valid", /*optional=*/true, "Whether the record passes the structural checks under the registry in force"},
                {RPCResult::Type::BOOL, "anchored", /*optional=*/true, "Whether the record is in the index"},
                {RPCResult::Type::BOOL, "anchored_on_disk", /*optional=*/true, "Whether the record is in the table on disk"},
                {RPCResult::Type::NUM, "height", /*optional=*/true, "Height of the block that first held the record"},
                {RPCResult::Type::NUM, "tx_position", /*optional=*/true, "Position of the transaction in that block"},
                {RPCResult::Type::NUM, "output_index", /*optional=*/true, "Index of the output"},
            }},
        RPCExamples{HelpExampleCli("getqsaveanchor", "") + HelpExampleRpc("getqsaveanchor", "")},
        [&](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue {
            ChainstateManager& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            CCoinsViewDB& db = chainman.ActiveChainstate().CoinsDB();
            const auto registry = QSAVE::registered::ActiveRegistry(chainman.GetParams().GetChainType());
            UniValue o(UniValue::VOBJ);
            o.pushKV("registry_in_force", registry != nullptr);
            if (registry) {
                o.pushKV("registry_hash", registry->hash.ToString());
                o.pushKV("cutoff_height", registry->watermark_cutoff_height);
                o.pushKV("cutoff_inclusive", registry->cutoff_rule == QSAVE::registered::CutoffRule::INCLUSIVE);
            }
            if (const auto marker = db.ReadQsaveAnchorMarker()) {
                o.pushKV("marker_registry_hash", marker->registry_hash.ToString());
                o.pushKV("marker_from_height", marker->from_height);
            }
            o.pushKV("pending_changes", uint64_t{db.QsaveAnchors().PendingAnchors().size()});
            o.pushKV("records_on_disk", uint64_t{db.QsaveCountAnchorsOnDisk()});
            if (!request.params[0].isNull()) {
                const std::vector<unsigned char> record = ParseHexV(request.params[0], "record");
                const uint256 id = QSAVE::registered::RecordId(record);
                o.pushKV("record_id", id.ToString());
                QSAVE::registered::RecordView view;
                o.pushKV("structure_valid", registry != nullptr && QSAVE::registered::CheckRecordStructure(record, *registry, view));
                const auto anchor = db.QsaveAnchors().Get(id);
                o.pushKV("anchored", anchor.has_value());
                o.pushKV("anchored_on_disk", db.ReadAnchor(id).has_value());
                if (anchor) {
                    o.pushKV("height", anchor->height);
                    o.pushKV("tx_position", uint64_t{anchor->tx_position});
                    o.pushKV("output_index", uint64_t{anchor->output_index});
                }
            }
            return o;
        },
    };
}

//! Everything a wallet needs to compute a recovery address and to build a
//! protective redirection, from the profile this node enforces. getqsaveinfo
//! reports hashes; this reports the contents those hashes commit to. Read-only.
static RPCMethod getqsaverecoveryprofile()
{
    return RPCMethod{
        "getqsaverecoveryprofile",
        "Return the recovery profile this node enforces, in full: the identifiers an entry record repeats,\n"
        "the recovery magic, the fee limits, the policy table and the recovery pool's control structure\n"
        "(every keyholder's classical key and Profile S key hash). With these a wallet computes a recovery\n"
        "address itself. If the three optional arguments are given, also derive the recovery identifier,\n"
        "witness script and scriptPubKey for one redirection.\n"
        "Fixed for a shipping profile: the veto rule (the confirmed veto and no other option) and\n"
        "owner_beats_pending on (an owner with a valid second factor takes a coin back while a pool release\n"
        "of it is pending). The other values of the control structure are not yet fixed.\n",
        {
            {"source_set_hash", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "32 bytes, wire order: the hash of the source descriptor of the one coin the recovery output is for"},
            {"source_classification_hash", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "32 bytes, wire order"},
            {"recovery_nonce", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "32 bytes, wire order: the nonce the wallet chose"},
        },
        RPCResult{RPCResult::Type::ANY, "", "The profile as a JSON object (all hashes in wire order)"},
        RPCExamples{HelpExampleCli("getqsaverecoveryprofile", "")},
        [](const RPCMethod&, const JSONRPCRequest& request) -> UniValue {
            using namespace QSAVE::recovery;
            NodeContext& node = EnsureAnyNodeContext(request.context);
            const ChainstateManager& chainman = EnsureChainman(node);
            const std::optional<QSAVE::QSAVEProductionProfile> profile = QSAVE::LoadQSAVEProfile(chainman.GetParams());
            if (!profile.has_value() || !profile->loaded || !profile->recovery.has_value()) {
                throw JSONRPCError(RPC_MISC_ERROR, "no QSAVE recovery profile is loaded on this chain");
            }
            const QSAVERecoveryProfile& rec = *profile->recovery;
            const auto hex256 = [](const uint256& v) { return HexStr(std::span<const unsigned char>{v.begin(), 32}); };

            UniValue obj(UniValue::VOBJ);
            obj.pushKV("record_version", static_cast<int>(RECOVERY_TEMPLATE_RECORD_VERSION));
            obj.pushKV("network_id", hex256(profile->network_id));
            obj.pushKV("activation_id", hex256(profile->activation_id));
            obj.pushKV("conditional_profile_hash", hex256(rec.conditional_profile_hash));
            obj.pushKV("automatic_factor_registry_hash", hex256(rec.automatic_factor_registry_hash));
            obj.pushKV("post_quantum_native_registry_hash", hex256(rec.post_quantum_native_registry_hash));
            obj.pushKV("recovery_profile_id", hex256(rec.recovery_profile_id));
            obj.pushKV("recovery_profile_hash", hex256(rec.recovery_profile_hash));
            obj.pushKV("recovery_policy_id", hex256(rec.recovery_policy_id));
            obj.pushKV("recovery_magic", HexStr(rec.recovery_magic));
            obj.pushKV("carrier_chunk_payload_bytes", static_cast<uint64_t>(RECOVERY_CARRIER_CHUNK_PAYLOAD_BYTES));
            obj.pushKV("rapid_recovery_delay_blocks", static_cast<uint64_t>(rec.rapid_recovery_delay_blocks));
            obj.pushKV("maximum_recovery_absolute_fee", rec.maximum_recovery_absolute_fee);
            obj.pushKV("maximum_recovery_fee_rate", rec.maximum_recovery_fee_rate);
            obj.pushKV("pq_quorum_verifier_id", hex256(rec.pq_quorum_verifier_id));
            // The release routes and the verifier each is pinned to.
            UniValue routes(UniValue::VARR);
            for (const auto& route : rec.routes) {
                UniValue r(UniValue::VOBJ);
                r.pushKV("route_number", static_cast<int>(route.route_number));
                r.pushKV("verifier_id", hex256(route.verifier_id));
                r.pushKV("enabled", route.enabled);
                routes.push_back(std::move(r));
            }
            obj.pushKV("routes", std::move(routes));

            UniValue policy(UniValue::VARR);
            for (const QSAVERecoveryPolicyRow& row : rec.policy_table) {
                UniValue r(UniValue::VOBJ);
                r.pushKV("evidence_class", row.evidence_class);
                r.pushKV("provisional_release_bps", row.provisional_release_bps);
                r.pushKV("reserve_bps", row.reserve_bps);
                r.pushKV("challenge_blocks", static_cast<uint64_t>(row.challenge_blocks));
                r.pushKV("reserve_blocks", static_cast<uint64_t>(row.reserve_blocks));
                policy.push_back(std::move(r));
            }
            obj.pushKV("policy_table", std::move(policy));

            // The control structure: its canonical bytes (what a wallet should
            // keep and hash) and the same thing spelled out.
            const PoolControl& c = rec.control;
            const auto member = [&hex256](const PoolMember& m) {
                UniValue o(UniValue::VOBJ);
                o.pushKV("classical_key", HexStr(m.classical));
                o.pushKV("pq_key_hash", hex256(m.pq_key_hash));
                return o;
            };
            UniValue control(UniValue::VOBJ);
            control.pushKV("encoding", HexStr(c.Encode()));
            control.pushKV("pool_control_hash", hex256(PoolControlHash(c)));
            control.pushKV("pq_parameter_set", static_cast<int>(c.pq_entry.parameter_set));
            control.pushKV("pq_authority_profile", static_cast<int>(c.pq_entry.authority_profile));
            control.pushKV("pq_signature_bytes", static_cast<uint64_t>(c.pq_entry.signature_bytes));
            UniValue groups(UniValue::VARR);
            for (const PoolGroup& g : c.groups) {
                UniValue go(UniValue::VOBJ);
                go.pushKV("threshold", g.threshold);
                UniValue ms(UniValue::VARR);
                for (const PoolMember& m : g.members) ms.push_back(member(m));
                go.pushKV("members", std::move(ms));
                groups.push_back(std::move(go));
            }
            control.pushKV("groups", std::move(groups));
            UniValue levels(UniValue::VARR);
            for (const PoolLevel& l : c.levels) {
                UniValue lo(UniValue::VOBJ);
                UniValue gs(UniValue::VARR);
                for (uint8_t g : l.groups) gs.push_back(static_cast<int>(g));
                lo.pushKV("groups", std::move(gs));
                lo.pushKV("delay_blocks", static_cast<uint64_t>(l.delay_blocks));
                levels.push_back(std::move(lo));
            }
            control.pushKV("levels", std::move(levels));
            UniValue veto(UniValue::VARR);
            for (const PoolMember& m : c.veto_holders) veto.push_back(member(m));
            control.pushKV("veto_holders", std::move(veto));
            control.pushKV("veto_fix", static_cast<int>(c.veto_fix));
            control.pushKV("veto_confirm_blocks", static_cast<uint64_t>(c.veto_confirm_blocks));
            control.pushKV("min_veto_holders", c.min_veto_holders);
            control.pushKV("removal_effect_delay_blocks", static_cast<uint64_t>(c.removal_effect_delay_blocks));
            control.pushKV("owner_beats_pending", c.owner_beats_pending);
            control.pushKV("rate_limit_sats", c.rate_limit_sats);
            control.pushKV("rate_window_blocks", static_cast<uint64_t>(c.rate_window_blocks));
            obj.pushKV("pool_control", std::move(control));

            // What the node's pool state holds for this profile, as the next
            // block would see it (recovery/pool_state.h). Empty unless a
            // switch that keeps state is on.
            {
                LOCK(cs_main);
                Chainstate& chainstate = chainman.ActiveChainstate();
                const int next_height = chainstate.m_chain.Height() + 1;
                const PoolState& pool_state = chainstate.CoinsDB().QsavePoolState();
                UniValue ps(UniValue::VOBJ);
                ps.pushKV("as_of_height", next_height);
                UniValue removals(UniValue::VARR);
                for (size_t i = 0; i < c.veto_holders.size(); ++i) {
                    const std::optional<int32_t> recorded = pool_state.RemovalHeight(rec.recovery_profile_hash, static_cast<uint8_t>(i), next_height);
                    if (!recorded.has_value()) continue;
                    UniValue r(UniValue::VOBJ);
                    r.pushKV("holder", static_cast<int>(i));
                    r.pushKV("recorded_height", *recorded);
                    r.pushKV("in_force_from_height", static_cast<int64_t>(*recorded) + c.removal_effect_delay_blocks + 1);
                    removals.push_back(std::move(r));
                }
                ps.pushKV("removals", std::move(removals));
                ps.pushKV("removals_in_force", static_cast<int>(pool_state.RemovalsInForce(rec.recovery_profile_hash, c.removal_effect_delay_blocks, next_height)));
                if (c.rate_limit_sats != 0) {
                    const int64_t used = pool_state.ReleasedInWindow(rec.recovery_profile_hash, c.rate_window_blocks, next_height);
                    ps.pushKV("rate_limit_sats", c.rate_limit_sats);
                    ps.pushKV("rate_window_blocks", static_cast<uint64_t>(c.rate_window_blocks));
                    ps.pushKV("released_in_window_sats", used);
                    ps.pushKV("room_in_next_block_sats", std::max<int64_t>(0, c.rate_limit_sats - used));
                }
                obj.pushKV("pool_state", std::move(ps));
            }

            // Optional: one recovery address, derived as an entry must derive it.
            if (!request.params[0].isNull() || !request.params[1].isNull() || !request.params[2].isNull()) {
                const auto arg256 = [&request](size_t i, const char* name) {
                    const std::vector<unsigned char> b = ParseHexV(request.params[i], name);
                    if (b.size() != 32) throw JSONRPCError(RPC_INVALID_PARAMETER, std::string{name} + " must be 32 bytes");
                    uint256 v;
                    std::copy(b.begin(), b.end(), v.begin());
                    return v;
                };
                RecoveryRecord record;
                record.network_id = profile->network_id;
                record.activation_id = profile->activation_id;
                record.conditional_profile_hash = rec.conditional_profile_hash;
                record.recovery_profile_id = rec.recovery_profile_id;
                record.recovery_policy_id = rec.recovery_policy_id;
                record.source_set_hash = arg256(0, "source_set_hash");
                record.source_classification_hash = arg256(1, "source_classification_hash");
                record.recovery_nonce = arg256(2, "recovery_nonce");
                record.recovery_id = ComputeRecoveryId(record);
                RecoveryScriptMetadata meta;
                meta.network_id = record.network_id;
                meta.activation_id = record.activation_id;
                meta.recovery_profile_id = record.recovery_profile_id;
                meta.recovery_policy_id = record.recovery_policy_id;
                meta.recovery_id = record.recovery_id;
                meta.source_set_hash = record.source_set_hash;
                const CScript witness = BuildRecoveryWitnessScript(meta, rec);
                UniValue d(UniValue::VOBJ);
                d.pushKV("recovery_id", hex256(record.recovery_id));
                d.pushKV("witness_script", HexStr(witness));
                d.pushKV("scriptPubKey", HexStr(RecoveryScriptPubKey(witness)));
                obj.pushKV("derived", std::move(d));
            }
            return obj;
        },
    };
}

// ---------------------------------------------------------------------------
// QSAVE: what a wallet that is not the node's
// own needs from a node. Three read-only RPCs: the registry in force in full,
// the entry data of a recovery output, and the size of a spend with its proof
// transaction.
// ---------------------------------------------------------------------------

static RPCMethod getqsaveregistry()
{
    return RPCMethod{
        "getqsaveregistry",
        "Returns the registered-route registry in force on this chain, in full: the height at which advance registration ends, the rules, and for\n"
        "every entry the QD4 authority profile byte, the parameter set, the accepted record formats and source\n"
        "profiles, the factor id and version, and the key and signature lengths. With these a wallet makes a\n"
        "registration this node will index and a factor it will verify.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::BOOL, "registry_in_force", "Whether a registered-route registry is in force on this chain"},
                {RPCResult::Type::STR_HEX, "registry_hash", /*optional=*/true, "The hash of the registry in force"},
                {RPCResult::Type::NUM, "version", /*optional=*/true, "The registry version"},
                {RPCResult::Type::NUM, "network_id", /*optional=*/true, "The QD4 network id (record byte 5): 0 main, 1 testnet, 2 signet, 3 regtest"},
                {RPCResult::Type::NUM, "cutoff_height", /*optional=*/true, "The height at which advance registration ends"},
                {RPCResult::Type::BOOL, "cutoff_inclusive", /*optional=*/true, "Whether a record mined at the height at which advance registration ends is within advance registration"},
                {RPCResult::Type::NUM, "last_indexed_height", /*optional=*/true, "The last height at which a mined record is indexed"},
                {RPCResult::Type::NUM, "min_cutoff_to_enforcement_gap", /*optional=*/true, "Blocks required between the height at which advance registration ends and the enforcement height"},
                {RPCResult::Type::STR, "successor_rule", /*optional=*/true, "\"none\": no record mined after advance registration ends is ever a factor"},
                {RPCResult::Type::STR, "duplicate_rule", /*optional=*/true, "\"each_accepted\": a factor may open any indexed record of the spent script"},
                {RPCResult::Type::STR, "release_rule", /*optional=*/true, "\"single_source\": a release from recovery by this factor covers single-source items"},
                {RPCResult::Type::ARR, "entries", /*optional=*/true, "One per authority profile, ascending",
                    {{RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::NUM, "authority_profile", "QD4 record byte 6"},
                            {RPCResult::Type::STR, "kind", "\"signature_authority\""},
                            {RPCResult::Type::NUM, "parameter_set", "The parameter set number (the last arc of its NIST OID)"},
                            {RPCResult::Type::STR, "parameter_set_name", "For example \"SLH-DSA-SHA2-128s\"; \"unknown\" if this build has no such set"},
                            {RPCResult::Type::STR, "verifier", "\"slh_dsa_pure\""},
                            {RPCResult::Type::STR, "status", "\"optional\" or \"mandatory\""},
                            {RPCResult::Type::ARR, "record_formats", "The QD4 format ids (record byte 4) accepted: 65 (0x41 single), 66 (0x42 batch), 67 (0x43 checkable)",
                                {{RPCResult::Type::NUM, "", "format id"}}},
                            {RPCResult::Type::ARR, "source_profiles", "The QD4 source profile ids (record byte 7) accepted",
                                {{RPCResult::Type::NUM, "", "source profile id"}}},
                            {RPCResult::Type::STR_HEX, "factor_id", "Key 0 of the authorization context"},
                            {RPCResult::Type::NUM, "factor_version", "Key 1 of the authorization context"},
                            {RPCResult::Type::STR_HEX, "context", "The FIPS 205 context string"},
                            {RPCResult::Type::NUM, "public_key_bytes", "Length of a public key"},
                            {RPCResult::Type::NUM, "signature_bytes", "Length of a signature"},
                            {RPCResult::Type::NUM, "verify_cost", "Cost units charged per factor"},
                        }}}},
            }},
        RPCExamples{HelpExampleCli("getqsaveregistry", "") + HelpExampleRpc("getqsaveregistry", "")},
        [](const RPCMethod&, const JSONRPCRequest& request) -> UniValue {
            using namespace QSAVE::registered;
            ChainstateManager& chainman = EnsureAnyChainman(request.context);
            const auto registry = ActiveRegistry(chainman.GetParams().GetChainType());
            UniValue o(UniValue::VOBJ);
            o.pushKV("registry_in_force", registry != nullptr);
            if (registry == nullptr) return o;
            const bool inclusive{registry->cutoff_rule == CutoffRule::INCLUSIVE};
            o.pushKV("registry_hash", registry->hash.ToString());
            o.pushKV("version", int{registry->version});
            o.pushKV("network_id", int{registry->network_id});
            o.pushKV("cutoff_height", registry->watermark_cutoff_height);
            o.pushKV("cutoff_inclusive", inclusive);
            o.pushKV("last_indexed_height", registry->watermark_cutoff_height - (inclusive ? 0 : 1));
            o.pushKV("min_cutoff_to_enforcement_gap", uint64_t{registry->min_cutoff_to_enforcement_gap});
            o.pushKV("successor_rule", registry->successor_rule == SuccessorRule::NONE ? "none" : "unknown");
            o.pushKV("duplicate_rule", registry->duplicate_rule == DuplicateRule::EACH_ACCEPTED ? "each_accepted" : "unknown");
            o.pushKV("release_rule", registry->release_rule == ReleaseRule::SINGLE_SOURCE ? "single_source" : "unknown");
            UniValue entries(UniValue::VARR);
            for (const RegistryEntry& e : registry->entries) {
                UniValue j(UniValue::VOBJ);
                j.pushKV("authority_profile", int{e.authority_profile});
                j.pushKV("kind", e.kind == FactorKind::SIGNATURE_AUTHORITY ? "signature_authority" : "unknown");
                j.pushKV("parameter_set", int{e.parameter_set});
                const slhdsa::Params* params = slhdsa::GetParams(e.parameter_set);
                j.pushKV("parameter_set_name", params != nullptr ? params->name : "unknown");
                j.pushKV("verifier", e.verifier == VerifierId::SLH_DSA_PURE ? "slh_dsa_pure" : "unknown");
                j.pushKV("status", e.status == EntryStatus::MANDATORY ? "mandatory" : e.status == EntryStatus::OPTIONAL ? "optional" : "unknown");
                UniValue formats(UniValue::VARR);
                if (e.record_formats & FORMAT_BIT_SINGLE) formats.push_back(0x41);
                if (e.record_formats & FORMAT_BIT_BATCH) formats.push_back(0x42);
                if (e.record_formats & FORMAT_BIT_CHECKABLE) formats.push_back(0x43);
                j.pushKV("record_formats", std::move(formats));
                UniValue sources(UniValue::VARR);
                for (const uint8_t s : e.source_profiles) sources.push_back(int{s});
                j.pushKV("source_profiles", std::move(sources));
                j.pushKV("factor_id", HexStr(e.factor_id));
                j.pushKV("factor_version", uint64_t{e.factor_version});
                j.pushKV("context", HexStr(e.context));
                j.pushKV("public_key_bytes", int{e.public_key_bytes});
                j.pushKV("signature_bytes", uint64_t{e.signature_bytes});
                j.pushKV("verify_cost", uint64_t{e.verify_cost});
                entries.push_back(std::move(j));
            }
            o.pushKV("entries", std::move(entries));
            return o;
        },
    };
}

static const char* RecoveryInputClassName(QSAVE::recovery::RecoveryInputClass c)
{
    switch (c) {
    case QSAVE::recovery::RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED: return "unmigrated_two_factor_required";
    case QSAVE::recovery::RecoveryInputClass::POST_QUANTUM_NATIVE: return "post_quantum_native";
    case QSAVE::recovery::RecoveryInputClass::PROVABLY_UNSPENDABLE: return "provably_unspendable";
    case QSAVE::recovery::RecoveryInputClass::KEYLESS_ANCHOR: return "keyless_anchor";
    }
    return "unknown";
}

static const char* ExecutedPathKindName(QSAVE::recovery::ExecutedPathKind k)
{
    switch (k) {
    case QSAVE::recovery::ExecutedPathKind::MARKER: return "marker";
    case QSAVE::recovery::ExecutedPathKind::EXTRACTED: return "extracted";
    case QSAVE::recovery::ExecutedPathKind::OPAQUE: return "opaque";
    }
    return "unknown";
}

static RPCMethod getqsaverecoveryentry()
{
    return RPCMethod{
        "getqsaverecoveryentry",
        "Returns what a release of one output held in protective recovery needs: the witness script of the\n"
        "output, the nonce of its entry record and the source descriptors, each as the release record carries\n"
        "it. The node rebuilds them from the block that holds the redirection and that block's undo data, as\n"
        "the redirection was checked, so a wallet can release an output it did not make. The output must be\n"
        "unspent and confirmed, and made by a protective redirection (an entry record); an output a pool\n"
        "release made (pending, reserve) has no entry record. Needs the block and its undo data on disk.\n",
        {
            {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The transaction id of the redirection"},
            {"n", RPCArg::Type::NUM, RPCArg::Optional::NO, "The output index"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "txid", "The transaction id"},
                {RPCResult::Type::NUM, "vout", "The output index"},
                {RPCResult::Type::NUM, "amount_sat", "The value held, in satoshis"},
                {RPCResult::Type::NUM, "height", "The height of the block that holds the redirection"},
                {RPCResult::Type::NUM, "confirmations", "Blocks on top of it, itself included"},
                {RPCResult::Type::STR_HEX, "scriptPubKey", "The recovery output's script"},
                {RPCResult::Type::STR_HEX, "witness_script", "The recovery witness script (its SHA256 is the output's program)"},
                {RPCResult::Type::STR_HEX, "recovery_nonce", "32 bytes, wire order: the nonce of the entry record"},
                {RPCResult::Type::STR_HEX, "recovery_id", "32 bytes, wire order: this output's recovery identifier, the one its script holds"},
                {RPCResult::Type::STR_HEX, "source_set_hash", "32 bytes, wire order: the hash of this output's one source descriptor"},
                {RPCResult::Type::STR_HEX, "source_classification_hash", "32 bytes, wire order: of this output's one source"},
                {RPCResult::Type::NUM, "entry_inputs", "The number of inputs of the redirection. Each factorless input has its own recovery output; a fee-only input (one that carries a second factor) has none"},
                {RPCResult::Type::STR_HEX, "entry_record", "The entry record, as its carrier outputs hold it. With several inputs its source hashes and identifier are those of the whole source set, and differ from this output's"},
                {RPCResult::Type::ARR, "recovery_vouts", "Every output of the redirection that is this recovery output's script: this output alone",
                    {{RPCResult::Type::NUM, "", "output index"}}},
                {RPCResult::Type::ARR, "sources", "The one source of this output: the input of the redirection that the output's script names",
                    {{RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::NUM, "input_index", "The input's index in the redirection"},
                            {RPCResult::Type::STR_HEX, "txid", "The output it spent"},
                            {RPCResult::Type::NUM, "vout", "The output it spent"},
                            {RPCResult::Type::NUM, "amount_sat", "The amount it spent"},
                            {RPCResult::Type::STR_HEX, "scriptPubKey", "The script it spent: the script a release factor must be for"},
                            {RPCResult::Type::BOOL, "coinbase", "Whether the output it spent was a coinbase output"},
                            {RPCResult::Type::STR, "base_type", "QSAVE prevout script type"},
                            {RPCResult::Type::STR, "classification", "The recovery input class"},
                            {RPCResult::Type::STR, "executed_path_kind", "\"marker\", \"extracted\" or \"opaque\""},
                            {RPCResult::Type::STR_HEX, "executed_path", "The executed-path bytes"},
                            {RPCResult::Type::STR_HEX, "descriptor", "The source descriptor in its canonical encoding, as a release record carries it"},
                        }}}},
            }},
        RPCExamples{HelpExampleCli("getqsaverecoveryentry", "\"txid\" 0") + HelpExampleRpc("getqsaverecoveryentry", "\"txid\", 0")},
        [](const RPCMethod&, const JSONRPCRequest& request) -> UniValue {
            using namespace QSAVE::recovery;
            NodeContext& node = EnsureAnyNodeContext(request.context);
            ChainstateManager& chainman = EnsureChainman(node);
            const std::optional<QSAVE::QSAVEProductionProfile> profile = QSAVE::LoadQSAVEProfile(chainman.GetParams());
            if (!profile.has_value() || !profile->loaded || !profile->recovery.has_value()) {
                throw JSONRPCError(RPC_MISC_ERROR, "no QSAVE recovery profile is loaded on this chain");
            }
            const QSAVERecoveryProfile& rec = *profile->recovery;
            const auto hex256 = [](const uint256& v) { return HexStr(std::span<const unsigned char>{v.begin(), 32}); };
            const Txid txid{Txid::FromUint256(ParseHashV(request.params[0], "txid"))};
            const COutPoint outpoint{txid, request.params[1].getInt<uint32_t>()};

            CBlock block;
            CBlockUndo undo;
            Coin coin;
            int tip_height{0};
            {
                LOCK(cs_main);
                Chainstate& chainstate = chainman.ActiveChainstate();
                const std::optional<Coin> found = chainstate.CoinsTip().GetCoin(outpoint);
                if (!found.has_value()) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "not an unspent confirmed output");
                }
                coin = *found;
                tip_height = chainstate.m_chain.Height();
                const CBlockIndex* pindex = chainstate.m_chain[static_cast<int>(coin.nHeight)];
                if (pindex == nullptr) throw JSONRPCError(RPC_MISC_ERROR, "the output's block is not on the active chain");
                if (!chainman.m_blockman.ReadBlock(block, *pindex) || !chainman.m_blockman.ReadBlockUndo(undo, *pindex)) {
                    throw JSONRPCError(RPC_MISC_ERROR, "the block that holds the redirection, or its undo data, is not on disk (pruned)");
                }
            }
            const char* const no_entry{"the transaction that made this output carries no recovery entry record"};
            // A coinbase transaction is never a redirection.
            if (!block.vtx.empty() && block.vtx[0]->GetHash() == txid) throw JSONRPCError(RPC_INVALID_PARAMETER, no_entry);
            size_t index{0};
            for (size_t i = 1; i < block.vtx.size(); ++i) {
                if (block.vtx[i]->GetHash() == txid) {
                    index = i;
                    break;
                }
            }
            if (index == 0 || index - 1 >= undo.vtxundo.size()) {
                throw JSONRPCError(RPC_MISC_ERROR, "the transaction is not in the output's block");
            }
            const CTransaction& tx = *block.vtx[index];
            const CTxUndo& txundo = undo.vtxundo[index - 1];
            if (txundo.vprevout.size() != tx.vin.size()) throw JSONRPCError(RPC_MISC_ERROR, "undo data does not match the transaction");

            std::vector<RecoveryCarrierPayload> records;
            std::vector<uint32_t> carrier_vouts;
            const char* reason{nullptr};
            const RecoveryCarrierPayload* entry_payload{nullptr};
            if (ExtractRecoveryCarriers(tx, rec.recovery_magic, records, carrier_vouts, reason)) {
                for (const RecoveryCarrierPayload& p : records) {
                    if (p.kind == RecordKind::ENTRY) entry_payload = &p;
                }
            }
            const std::optional<RecoveryRecord> record = entry_payload != nullptr ? DecodeEntryRecord(entry_payload->payload) : std::nullopt;
            if (!record.has_value()) throw JSONRPCError(RPC_INVALID_PARAMETER, no_entry);
            std::vector<SourceDescriptor> sources;
            for (uint32_t i = 0; i < tx.vin.size(); ++i) {
                sources.push_back(BuildSourceDescriptor(rec, i, tx.vin[i], txundo.vprevout[i].out, txundo.vprevout[i].IsCoinBase()));
            }
            // The same recomputations the redirection was accepted on.
            if (SourceSetHash(sources) != record->source_set_hash ||
                SourceClassificationHash(sources) != record->source_classification_hash ||
                ComputeRecoveryId(*record) != record->recovery_id) {
                throw JSONRPCError(RPC_MISC_ERROR, "the entry record does not match the inputs of its transaction");
            }
            // Each input of a redirection has its own recovery output, at the
            // input's index, whose script names that one source. What
            // is reported is that output's own: its identifier, its source-set
            // hash and its one source. With one input they are the record's.
            // A redirection may also hold fee-only inputs, which have no
            // recovery output, so output k is the k-th FACTORLESS input's and
            // not always input k's. Which inputs were fee-only is in the
            // paired proof transaction, not here; the output's own script
            // says which source it is, since each input's script differs. The
            // input at the output's index is tried first.
            const size_t entry_inputs = sources.size();
            std::optional<size_t> own_index;
            RecoveryRecord own_record = *record;
            CScript witness_script, spk;
            for (size_t step = 0; step <= entry_inputs && !own_index.has_value(); ++step) {
                const size_t i = step == 0 ? outpoint.n : step - 1;
                if (i >= entry_inputs || (step > 0 && i == outpoint.n)) continue;
                const RecoveryRecord candidate = entry_inputs == 1 ? *record : EntryRecordForSource(*record, sources[i]);
                const CScript candidate_script = BuildRecoveryWitnessScript(EntryMetadataFromRecord(candidate), rec);
                if (coin.out.scriptPubKey == RecoveryScriptPubKey(candidate_script)) {
                    own_index = i;
                    own_record = candidate;
                    witness_script = candidate_script;
                    spk = RecoveryScriptPubKey(candidate_script);
                }
            }
            if (!own_index.has_value()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "the output is not a recovery output of its transaction's entry record");
            }
            const SourceDescriptor own_source = sources[*own_index];
            sources.assign(1, own_source);

            UniValue o(UniValue::VOBJ);
            o.pushKV("txid", txid.GetHex());
            o.pushKV("vout", uint64_t{outpoint.n});
            o.pushKV("amount_sat", coin.out.nValue);
            o.pushKV("height", int{static_cast<int>(coin.nHeight)});
            o.pushKV("confirmations", tip_height - static_cast<int>(coin.nHeight) + 1);
            o.pushKV("scriptPubKey", HexStr(spk));
            o.pushKV("witness_script", HexStr(witness_script));
            o.pushKV("recovery_nonce", hex256(record->recovery_nonce));
            o.pushKV("recovery_id", hex256(own_record.recovery_id));
            o.pushKV("source_set_hash", hex256(own_record.source_set_hash));
            o.pushKV("source_classification_hash", hex256(own_record.source_classification_hash));
            o.pushKV("entry_inputs", uint64_t{entry_inputs});
            o.pushKV("entry_record", HexStr(EncodeEntryRecord(*record)));
            UniValue vouts(UniValue::VARR);
            for (uint32_t v = 0; v < tx.vout.size(); ++v) {
                if (tx.vout[v].scriptPubKey == spk) vouts.push_back(uint64_t{v});
            }
            o.pushKV("recovery_vouts", std::move(vouts));
            UniValue sources_json(UniValue::VARR);
            for (const SourceDescriptor& sd : sources) {
                UniValue j(UniValue::VOBJ);
                j.pushKV("input_index", uint64_t{sd.input_index});
                j.pushKV("txid", sd.outpoint.hash.GetHex());
                j.pushKV("vout", uint64_t{sd.outpoint.n});
                j.pushKV("amount_sat", sd.amount);
                j.pushKV("scriptPubKey", HexStr(sd.script_pub_key));
                j.pushKV("coinbase", sd.coinbase);
                j.pushKV("base_type", PrevoutScriptTypeName(sd.base_type));
                j.pushKV("classification", RecoveryInputClassName(sd.classification));
                j.pushKV("executed_path_kind", ExecutedPathKindName(sd.executed_path_kind));
                j.pushKV("executed_path", HexStr(sd.executed_path));
                j.pushKV("descriptor", HexStr(EncodeSourceDescriptor(sd)));
                sources_json.push_back(std::move(j));
            }
            o.pushKV("sources", std::move(sources_json));
            return o;
        },
    };
}

//! One input of a spend of the given family with signatures of the largest
//! size, and the output it spends. The sizes are what matters; nothing here
//! verifies.
static bool QsaveEstimateInput(const std::string& type, uint32_t n, CTxIn& in, CTxOut& spent)
{
    const std::vector<unsigned char> ecdsa(73, 0x30), pubkey(33, 0x02), schnorr(65, 0x01);
    in = CTxIn{COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(1 + n)}), n}};
    in.nSequence = 0xfffffffd;
    spent.nValue = 100000;
    if (type == "p2wpkh") {
        spent.scriptPubKey = CScript() << OP_0 << std::vector<unsigned char>(20, 0x11);
        in.scriptWitness.stack = {ecdsa, pubkey};
    } else if (type == "p2pkh") {
        spent.scriptPubKey = CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0x11) << OP_EQUALVERIFY << OP_CHECKSIG;
        in.scriptSig = CScript() << ecdsa << pubkey;
    } else if (type == "p2sh-p2wpkh") {
        const CScript redeem = CScript() << OP_0 << std::vector<unsigned char>(20, 0x11);
        const uint160 h = Hash160(redeem);
        spent.scriptPubKey = CScript() << OP_HASH160 << std::vector<unsigned char>(h.begin(), h.end()) << OP_EQUAL;
        in.scriptSig = CScript() << std::vector<unsigned char>(redeem.begin(), redeem.end());
        in.scriptWitness.stack = {ecdsa, pubkey};
    } else if (type == "p2tr") {
        spent.scriptPubKey = CScript() << OP_1 << std::vector<unsigned char>(32, 0x11);
        in.scriptWitness.stack = {schnorr};
    } else {
        return false;
    }
    return true;
}

static RPCMethod estimateqsavepair()
{
    return RPCMethod{
        "estimateqsavepair",
        "Estimates the weight of a spend with its second factor, under the loaded profile, for one route and\n"
        "one script type: the spend itself, and the proof transaction that carries the factor (or, under the\n"
        "OP_RETURN carrier, the carrier outputs of the spend). The factor of a pair binds the spend's txid, so\n"
        "a wallet fixes the fee before the factor is made; this gives it the size to fix the fee for.\n"
        "Every figure is an upper bound: signatures are counted at their largest size, a registered factor at\n"
        "its largest size for the registry entry, and a seed proof at the size cap of its family (a proof made\n"
        "is smaller, by an amount that differs from proof to proof).\n",
        {
            {"route", RPCArg::Type::STR, RPCArg::Optional::NO, "\"registered\" (the SLH-DSA factor of a registered address) or \"seed\" (the seed proof)"},
            {"script_type", RPCArg::Type::STR, RPCArg::Optional::NO, "The type of every input: \"p2wpkh\", \"p2pkh\", \"p2sh-p2wpkh\" or \"p2tr\" (key path)"},
            {"inputs", RPCArg::Type::NUM, RPCArg::Default{1}, "The number of inputs, each with its own factor"},
            {"outputs", RPCArg::Type::NUM, RPCArg::Default{2}, "The number of outputs of the spend, each counted as a P2WPKH output (the carrier output is added)"},
            {"fee_rate", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"the node's minimum for relay"}, "Fee rate in sat/vB"},
            {"authority_profile", RPCArg::Type::NUM, RPCArg::DefaultHint{"the registry's first entry"}, "Route \"registered\": the registry entry (QD4 record byte 6)"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "route", "The route"},
                {RPCResult::Type::STR, "script_type", "The script type"},
                {RPCResult::Type::NUM, "inputs", "The number of inputs"},
                {RPCResult::Type::NUM, "outputs", "The number of outputs counted, without carrier outputs"},
                {RPCResult::Type::NUM, "proof_system_id", "The proof system (lane) of the loaded profile"},
                {RPCResult::Type::STR, "carrier_kind", "\"paired_proof_tx\" or \"output_op_return\""},
                {RPCResult::Type::STR, "aggregation_mode", "How the factors of several inputs are laid out"},
                {RPCResult::Type::NUM, "factor_bytes", "The size counted for one input's factor or proof"},
                {RPCResult::Type::NUM, "carrier_outputs", "Carrier outputs added to the spend"},
                {RPCResult::Type::NUM, "spend_weight", "The spend, with its carrier output(s)"},
                {RPCResult::Type::NUM, "proof_tx_weight", "The proof transaction (0 under the OP_RETURN carrier)"},
                {RPCResult::Type::NUM, "pair_weight", "The two together"},
                {RPCResult::Type::NUM, "pair_vsize", "The two together, in virtual bytes (each rounded up on its own)"},
                {RPCResult::Type::NUM, "verify_cost", "QSAVE verification cost units of the spend"},
                {RPCResult::Type::NUM, "max_verify_cost_per_block", "The block ceiling of the same unit"},
                {RPCResult::Type::NUM, "fee_rate", "The fee rate used, in sat/vB"},
                {RPCResult::Type::NUM, "fee_sat", "pair_vsize at that rate, in satoshis"},
                {RPCResult::Type::BOOL, "standard", "Whether each transaction is within the relay weight limit"},
            }},
        RPCExamples{HelpExampleCli("estimateqsavepair", "\"registered\" \"p2wpkh\"") + HelpExampleRpc("estimateqsavepair", "\"seed\", \"p2tr\", 1, 2, 5")},
        [](const RPCMethod&, const JSONRPCRequest& request) -> UniValue {
            NodeContext& node = EnsureAnyNodeContext(request.context);
            ChainstateManager& chainman = EnsureChainman(node);
            const std::optional<QSAVE::QSAVEProductionProfile> profile = QSAVE::LoadQSAVEProfile(chainman.GetParams());
            if (!profile.has_value() || !profile->loaded) {
                throw JSONRPCError(RPC_MISC_ERROR, "QSAVE profile not loaded for this chain");
            }
            const std::string route{request.params[0].get_str()};
            const std::string type{request.params[1].get_str()};
            const int n_in{request.params[2].isNull() ? 1 : request.params[2].getInt<int>()};
            const int n_out{request.params[3].isNull() ? 2 : request.params[3].getInt<int>()};
            if (n_in < 1 || n_in > 1000 || n_out < 1 || n_out > 1000) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "inputs and outputs must be between 1 and 1000");
            }

            // The spend, at its largest.
            CMutableTransaction spend;
            spend.version = 2;
            std::vector<CTxOut> spent(n_in);
            spend.vin.resize(n_in);
            for (int i = 0; i < n_in; ++i) {
                if (!QsaveEstimateInput(type, static_cast<uint32_t>(i), spend.vin[i], spent[i])) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "script_type must be \"p2wpkh\", \"p2pkh\", \"p2sh-p2wpkh\" or \"p2tr\"");
                }
            }
            for (int i = 0; i < n_out; ++i) spend.vout.emplace_back(1000, CScript() << OP_0 << std::vector<unsigned char>(20, 0x22));

            // The lane and the size of one factor.
            uint16_t lane{0};
            size_t factor_bytes{0};
            const QSAVE::PrevoutScriptType claim_type{QSAVE::ClassifyPrevout(spent[0], spend.vin[0])};
            if (route == "registered") {
                lane = QSAVE::registered::REGISTERED_LANE_PROOF_SYSTEM_ID;
                const auto registry = QSAVE::registered::ActiveRegistry(chainman.GetParams().GetChainType());
                if (registry == nullptr || registry->entries.empty()) {
                    throw JSONRPCError(RPC_MISC_ERROR, "no registered-route registry is in force on this chain");
                }
                const QSAVE::registered::RegistryEntry* entry{&registry->entries.front()};
                if (!request.params[5].isNull()) {
                    const int byte{request.params[5].getInt<int>()};
                    entry = byte >= 0 && byte <= 0xff ? registry->Find(static_cast<uint8_t>(byte)) : nullptr;
                    if (entry == nullptr) throw JSONRPCError(RPC_INVALID_PARAMETER, "the registry has no entry for that authority profile");
                }
                // The BIP322 source proof is a transaction with one input of
                // the script's type and one empty OP_RETURN output.
                CMutableTransaction to_sign;
                to_sign.version = 0;
                to_sign.vin.resize(1);
                CTxOut unused;
                QsaveEstimateInput(type, 0, to_sign.vin[0], unused);
                to_sign.vout.emplace_back(0, CScript() << OP_RETURN);
                const size_t source_proof{::GetSerializeSize(TX_WITH_WITNESS(to_sign))};
                // record length byte, the record at its longer form, the
                // blind, and three length-prefixed fields (spend_verifier.cpp).
                factor_bytes = 1 + QSAVE::registered::RECORD_BYTES_CHECKABLE + 32 + 2 + source_proof +
                               2 + entry->public_key_bytes + 4 + entry->signature_bytes;
            } else if (route == "seed") {
                QSAVE::seedproof::SourceFamily family{};
                if (type == "p2wpkh") {
                    lane = QSAVE::SEED_LANE_PROOF_SYSTEM_ID_P2WPKH;
                    family = QSAVE::seedproof::SourceFamily::P2WPKH;
                } else if (type == "p2pkh") {
                    lane = QSAVE::SEED_LANE_PROOF_SYSTEM_ID_P2PKH;
                    family = QSAVE::seedproof::SourceFamily::P2PKH;
                } else if (type == "p2sh-p2wpkh") {
                    lane = QSAVE::SEED_LANE_PROOF_SYSTEM_ID_P2SH_P2WPKH;
                    family = QSAVE::seedproof::SourceFamily::P2SH_P2WPKH;
                } else {
                    lane = QSAVE::SEED_LANE_PROOF_SYSTEM_ID_P2TR;
                    family = QSAVE::seedproof::SourceFamily::P2TR_KEY_PATH;
                }
                factor_bytes = QSAVE::QSAVEUnifiedSeedProofVerifier::WIRE_HEADER_BYTES + QSAVE::seedproof::unified::UnifiedMaxProofBytes(family);
            } else {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "route must be \"registered\" or \"seed\"");
            }
            const QSAVE::ProofSystemProfile* ps = profile->FindProofSystem(lane);
            if (ps == nullptr) {
                throw JSONRPCError(RPC_MISC_ERROR, strprintf("the loaded profile has no proof system %u: this route is not open for this script type", lane));
            }
            const QSAVE::AggregationMode mode{n_in == 1 ? QSAVE::AggregationMode::PER_TRANSACTION : QSAVE::AggregationMode::PER_AUTH_GROUP};
            if (std::find(ps->aggregation_modes.begin(), ps->aggregation_modes.end(), mode) == ps->aggregation_modes.end()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "the proof system does not allow one factor per input for this number of inputs");
            }

            // The bundle createqsavefactorspend makes, with factors of that size.
            QSAVE::QSAVEBundle bundle;
            bundle.version = 1;
            bundle.proof_system_id = lane;
            bundle.activation_id = profile->activation_id;
            bundle.aggregation_mode = mode;
            int64_t verify_cost{0};
            for (int i = 0; i < n_in; ++i) {
                QSAVE::QSAVEClaim claim;
                claim.input_index = static_cast<uint32_t>(i);
                claim.prevout = spend.vin[i].prevout;
                claim.prevout_script_type = claim_type;
                claim.auth_mode = QSAVE::AuthMode::HD_WALLET_ROOT;
                claim.proof_descriptor_index = static_cast<uint32_t>(i);
                claim.claim_metadata_hash = QSAVE::EmptyClaimMetadataHash();
                bundle.claims.push_back(claim);
                QSAVE::QSAVEProofDescriptor desc;
                desc.proof_payload_index = static_cast<uint32_t>(i);
                desc.aggregation_mode = mode;
                desc.first_claim_index = static_cast<uint32_t>(i);
                desc.claim_count = 1;
                desc.verifier_id = ps->verifier_id;
                desc.proof_shape_id = ps->proof_shape_id;
                bundle.proof_descriptors.push_back(desc);
                bundle.proofs.emplace_back(factor_bytes, 0);
                int64_t cost{0};
                if (!QSAVE::ComputedCostPerDescriptor(desc, lane, *profile, cost)) {
                    throw JSONRPCError(RPC_MISC_ERROR, "the cost table has no row for this proof shape");
                }
                verify_cost += cost;
            }
            bundle.binding_header.claims_root = QSAVE::BindingClaimsRoot(bundle.claims);
            bundle.binding_header.proof_descriptor_root = QSAVE::ProofDescriptorRoot(bundle.proof_descriptors);
            bundle.binding_header.metadata_hash = QSAVE::BundleMetadataHash(bundle.metadata);

            const bool pair_carrier{profile->carrier_kind == QSAVE::CarrierKind::PAIRED_PROOF_TX && profile->pair.has_value()};
            const char* enc_reason{nullptr};
            int carrier_outputs{0};
            int64_t proof_weight{0};
            if (pair_carrier) {
                spend.vout.emplace_back(0, profile->pair->carrier_script);
                carrier_outputs = 1;
                std::vector<std::vector<unsigned char>> stack;
                if (!QSAVE::BuildPairWitnessStack(bundle, profile->spend_magic, profile->consensus_limits, stack, enc_reason)) {
                    throw JSONRPCError(RPC_MISC_ERROR, std::string("a bundle of this size does not fit the carrier: ") + (enc_reason ? enc_reason : "?"));
                }
                const CTransaction spend_tx{spend};
                const CMutableTransaction proof = QSAVE::BuildPairProofTx(spend_tx.GetHash(), static_cast<uint32_t>(spend.vout.size() - 1),
                                                                         *profile->pair, std::move(stack));
                proof_weight = GetTransactionWeight(CTransaction{proof});
            } else {
                std::vector<CTxOut> carriers;
                if (!QSAVE::BuildQSAVECarrierOutputs(bundle, profile->spend_magic, static_cast<uint32_t>(spend.vout.size()),
                                                     profile->consensus_limits, carriers, enc_reason)) {
                    throw JSONRPCError(RPC_MISC_ERROR, std::string("a bundle of this size does not fit the carrier: ") + (enc_reason ? enc_reason : "?"));
                }
                for (const CTxOut& c : carriers) spend.vout.push_back(c);
                carrier_outputs = static_cast<int>(carriers.size());
            }
            const int64_t spend_weight{GetTransactionWeight(CTransaction{spend})};
            const int64_t pair_vsize{(spend_weight + 3) / 4 + (proof_weight + 3) / 4};

            CFeeRate rate;
            if (request.params[4].isNull()) {
                const CTxMemPool& mempool = EnsureMemPool(node);
                rate = std::max(mempool.GetMinFee(), mempool.m_opts.min_relay_feerate);
            } else {
                rate = CFeeRate{AmountFromValue(request.params[4], /*decimals=*/3)};
            }

            UniValue o(UniValue::VOBJ);
            o.pushKV("route", route);
            o.pushKV("script_type", type);
            o.pushKV("inputs", n_in);
            o.pushKV("outputs", n_out);
            o.pushKV("proof_system_id", int{lane});
            o.pushKV("carrier_kind", pair_carrier ? "paired_proof_tx" : "output_op_return");
            o.pushKV("aggregation_mode", mode == QSAVE::AggregationMode::PER_TRANSACTION ? "per_transaction" : "per_auth_group");
            o.pushKV("factor_bytes", uint64_t{factor_bytes});
            o.pushKV("carrier_outputs", carrier_outputs);
            o.pushKV("spend_weight", spend_weight);
            o.pushKV("proof_tx_weight", proof_weight);
            o.pushKV("pair_weight", spend_weight + proof_weight);
            o.pushKV("pair_vsize", pair_vsize);
            o.pushKV("verify_cost", verify_cost);
            o.pushKV("max_verify_cost_per_block", profile->consensus_limits.max_verify_cost_per_block);
            o.pushKV("fee_rate", static_cast<double>(rate.GetFeePerK()) / 1000.0);
            o.pushKV("fee_sat", rate.GetFee(static_cast<int32_t>(pair_vsize)));
            o.pushKV("standard", spend_weight <= MAX_STANDARD_TX_WEIGHT && proof_weight <= MAX_STANDARD_TX_WEIGHT);
            return o;
        },
    };
}

void RegisterQSAVERPCCommands(CRPCTable& t)
{
    // QSAVE: getqsaveinfo/getqsaveutxostatus group under
    // "blockchain"; decode/verify group under "rawtransactions" (they operate on
    // raw tx hex).
    static const CRPCCommand commands[]{
        {"blockchain", &getqsaveinfo},
        {"blockchain", &getqsaveanchor},
        {"blockchain", &getqsaverecoveryprofile},
        {"blockchain", &getqsaveutxostatus},
        {"blockchain", &getqsaveregistry},
        {"blockchain", &getqsaverecoveryentry},
        {"rawtransactions", &estimateqsavepair},
        {"rawtransactions", &decodeqsavebundle},
        {"rawtransactions", &verifyqsavebundle},
        {"rawtransactions", &createqsavefactorspend},
    };
    for (const auto& c : commands) {
        t.appendCommand(c.name, &c);
    }
}
