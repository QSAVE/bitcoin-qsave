// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: chain-specific production profile loader and fail-closed startup
// self-check. The profile
// is a consensus input. This module never infers a missing value, never uses a
// local default for a value the chain did not pin, and never accepts an unknown
// enum/range value for forward compatibility: any such case disables mandatory
// QSAVE (LoadQSAVEProfile returns std::nullopt or sets loaded=false) rather than
// guessing. A production chain that pins qsave_mandatory_height without a
// registered production verifier for its verifier_id fails the startup check.

#include <consensus/qsave/profile.h>

#include <consensus/qsave/bundle.h>     // AggregationMode, AuthMode, ComputeSpendMagic
#include <consensus/qsave/carrier.h>    // QSAVE_SPEND_MAGIC_BYTES
#include <consensus/qsave/deployment.h> // content hashes, native registry, deployment profile
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/registered/lane.h> // QSAVE integration: the registered route as a lane (ApplyLane, IsLaneOf)
#include <consensus/qsave/registered/spend_verifier.h> // MAX_SINGLE_KEY_SOURCE_FAMILY
#include <consensus/qsave/recovery/routes/seed_release.h> // QSAVE integration: release by seed proof
#include <consensus/qsave/recovery/routes/route_iface.h> // QSAVE protective recovery: startup route resolvability
#include <consensus/qsave/seedproof/seedproof_adapter.h> // QSAVE: the unified seed-proof verifier ids
#include <consensus/qsave/seedproof/statement.h> // SourceFamily
#include <consensus/qsave/verifier_iface.h> // GetQSAVEVerifier
#include <consensus/qsave/verify.h> // ValidateAuthModeForScriptType / UniversalScopeScriptTypes
#include <crypto/sha256.h>
#include <kernel/chainparams.h>
#include <tinyformat.h> // strprintf for the coverage-guard startup errors
#include <uint256.h>
#include <util/strencodings.h> // HexStr (devnet network id seed)
#include <util/chaintype.h>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <node/qsave_args.h>
#include <optional>
#include <string>
#include <vector>

namespace QSAVE {

// =====================================================================
// QSAVEProductionProfile::FindProofSystem
// =====================================================================

const ProofSystemProfile* QSAVEProductionProfile::FindProofSystem(uint16_t proof_system_id) const
{
    for (const ProofSystemProfile& ps : proof_systems) {
        if (ps.proof_system_id == proof_system_id) {
            return &ps;
        }
    }
    return nullptr;
}

namespace {

//! Single SHA256 of an ASCII tag (the QSAVE protocol specification bare Hash() == GetSHA256()). Used for the
//! v1-wide canonical_encoding_id constant == SHA256("QSAVE/v1/canonical-encoding").
uint256 SingleSHA256OfTag(const std::string& tag)
{
    uint256 out;
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size())
        .Finalize(out.begin());
    return out;
}

//! The v1-wide canonical encoding id (profile.h: canonical_encoding_id ==
//! SHA256("QSAVE/v1/canonical-encoding")). Not chain-specific (the QSAVE protocol specification).
uint256 CanonicalEncodingId()
{
    return SingleSHA256OfTag("QSAVE/v1/canonical-encoding");
}

//! Deterministic non-zero uint256 derived from a domain tag, used only to pin
//! internally consistent ids in the regtest profile (network_id, activation_id,
//! carrier_format_id, cost_table_id, ...). Production chains do not use these;
//! they ship a chain-pinned profile through CChainParams.
uint256 RegtestId(const std::string& tag)
{
    return SingleSHA256OfTag("QSAVE/regtest/" + tag);
}

//! True iff `mode` is one of the v1-defined AggregationMode values. Unknown
//! values must be rejected (fail closed; no forward-compatibility acceptance).
bool IsKnownAggregationMode(AggregationMode mode)
{
    switch (mode) {
    case AggregationMode::PER_TRANSACTION:
    case AggregationMode::PER_AUTH_GROUP:
        return true;
    }
    return false;
}

//! True iff `mode` is one of the v1-defined AuthMode values.
bool IsKnownAuthMode(AuthMode mode)
{
    switch (mode) {
    case AuthMode::HD_WALLET_ROOT:
    case AuthMode::ACCOUNT_ROOT:
    case AuthMode::SCRIPT_POLICY_ROOT:
        return true;
    }
    return false;
}

//! QSAVE (galaxy-compliance I2-W1): true iff `type` is one of the 13 v1-defined
//! PrevoutScriptType values (enum values 0..12). Unknown values fail closed.
bool IsKnownPrevoutScriptType(PrevoutScriptType type)
{
    switch (type) {
    case PrevoutScriptType::P2PK:
    case PrevoutScriptType::P2PKH:
    case PrevoutScriptType::P2SH_LEGACY_SCRIPT:
    case PrevoutScriptType::P2WPKH:
    case PrevoutScriptType::P2WSH:
    case PrevoutScriptType::P2TR:
    case PrevoutScriptType::BARE_MULTISIG:
    case PrevoutScriptType::BARE_SCRIPT:
    case PrevoutScriptType::PROVABLY_UNSPENDABLE:
    case PrevoutScriptType::UNKNOWN_STANDARD:
    case PrevoutScriptType::UNKNOWN_NONSTANDARD:
    case PrevoutScriptType::P2SH_P2WPKH:
    case PrevoutScriptType::P2SH_P2WSH:
        return true;
    }
    return false;
}

//! Class-name strings for the coverage-guard startup errors. MUST stay
//! byte-identical to the RPC helper PrevoutScriptTypeName (src/rpc/qsave.cpp).
const char* ScriptClassName(PrevoutScriptType type)
{
    switch (type) {
    case PrevoutScriptType::P2PK: return "P2PK";
    case PrevoutScriptType::P2PKH: return "P2PKH";
    case PrevoutScriptType::P2SH_LEGACY_SCRIPT: return "P2SH_LEGACY_SCRIPT";
    case PrevoutScriptType::P2WPKH: return "P2WPKH";
    case PrevoutScriptType::P2WSH: return "P2WSH";
    case PrevoutScriptType::P2TR: return "P2TR";
    case PrevoutScriptType::BARE_MULTISIG: return "BARE_MULTISIG";
    case PrevoutScriptType::BARE_SCRIPT: return "BARE_SCRIPT";
    case PrevoutScriptType::PROVABLY_UNSPENDABLE: return "PROVABLY_UNSPENDABLE";
    case PrevoutScriptType::UNKNOWN_STANDARD: return "UNKNOWN_STANDARD";
    case PrevoutScriptType::UNKNOWN_NONSTANDARD: return "UNKNOWN_NONSTANDARD";
    case PrevoutScriptType::P2SH_P2WPKH: return "P2SH_P2WPKH";
    case PrevoutScriptType::P2SH_P2WSH: return "P2SH_P2WSH";
    }
    return "UNKNOWN";
}

//! policy_limit <= consensus_limit, for unsigned ceilings.
template <typename T>
bool PolicyWithinConsensus(T policy_value, T consensus_value)
{
    return policy_value <= consensus_value;
}

//! Validate the assembled profile against the QSAVE protocol specification, "Production Profile" rules.
//! Rejects unknown enum values, inconsistent ids, and policy>consensus. On
//! success sets loaded=true and caches spend_magic. Fail closed: any failure
//! leaves loaded=false so mandatory QSAVE cannot be enabled. `chain_type` is
//! the chain the profile is being loaded FOR: a verifier that advertises no
//! auth mode (a unit-test double) is refused on any chain but regtest.
bool ValidateAndFinalizeProfile(QSAVEProductionProfile& profile, ChainType chain_type)
{
    profile.loaded = false;

    // profile_version: v1 only.
    if (profile.profile_version != 1) {
        return false;
    }

    // The canonical_encoding_id is a v1-wide constant; a mismatch means an
    // incompatible implementation -> fail closed (the QSAVE protocol specification).
    if (profile.canonical_encoding_id != CanonicalEncodingId()) {
        return false;
    }

    // Activation heights must be sane and correctly ordered. A non-negative
    // mandatory height must be >= the optional-spend height.
    if (profile.qsave_optional_spend_height < 0) {
        return false;
    }
    if (profile.qsave_mandatory_height < profile.qsave_optional_spend_height) {
        return false;
    }

    // At least one proof system must be pinned, each with a known set of
    // aggregation modes (reject unknown values; no extrapolation).
    if (profile.proof_systems.empty()) {
        return false;
    }
    for (const ProofSystemProfile& ps : profile.proof_systems) {
        if (ps.aggregation_modes.empty()) {
            return false;
        }
        for (AggregationMode mode : ps.aggregation_modes) {
            if (!IsKnownAggregationMode(mode)) {
                return false;
            }
        }
    }

    // direct_auth_modes / public_input_layouts / derivation schemes: reject any
    // unknown enum value.
    for (AuthMode mode : profile.direct_auth_modes) {
        if (!IsKnownAuthMode(mode)) {
            return false;
        }
    }
    // QSAVE: every proof system MUST declare its
    // own non-empty, known auth-mode set, and the profile-level
    // direct_auth_modes MUST equal the union of the per-system sets (every
    // profile mode provided by some system; every system mode declared at the
    // profile level). Wallet readiness gating consumes the profile-level union;
    // verifier capability is checked per system below.
    for (const ProofSystemProfile& ps : profile.proof_systems) {
        if (ps.direct_auth_modes.empty()) {
            return false;
        }
        for (AuthMode mode : ps.direct_auth_modes) {
            if (!IsKnownAuthMode(mode)) {
                return false;
            }
            if (std::find(profile.direct_auth_modes.begin(), profile.direct_auth_modes.end(),
                          mode) == profile.direct_auth_modes.end()) {
                return false;
            }
        }
    }
    for (AuthMode mode : profile.direct_auth_modes) {
        bool provided = false;
        for (const ProofSystemProfile& ps : profile.proof_systems) {
            if (std::find(ps.direct_auth_modes.begin(), ps.direct_auth_modes.end(), mode) !=
                ps.direct_auth_modes.end()) {
                provided = true;
                break;
            }
        }
        if (!provided) {
            return false;
        }
    }
    for (const QSAVEPublicInputLayout& layout : profile.public_input_layouts) {
        if (!IsKnownAuthMode(layout.auth_mode)) {
            return false;
        }
    }
    for (const DerivationSchemeProfile& ds : profile.derivation_schemes) {
        for (AuthMode mode : ds.applicable_auth_modes) {
            if (!IsKnownAuthMode(mode)) {
                return false;
            }
        }
    }

    // QSAVE: every auth mode a proof system declares
    // MUST be provable by ITS OWN pinned verifier. If the verifier is
    // registered (init.cpp registers it before the cached load; tests register
    // it explicitly), cross-check the PER-SYSTEM direct_auth_modes against its
    // SupportedAuthModes() and fail closed on any mode it cannot prove (a
    // profile that advertised an unsupported mode would declare a factor
    // path that no spend of that class could ever satisfy). The
    // check is per system, NOT the profile union, so verifiers that prove
    // different modes can coexist in one profile. When a
    // verifier is NOT yet registered (a registration-free unit fixture), its
    // check is skipped here and remains enforced by StartupCheckQSAVEProfile
    // once a mandatory height is pinned.
    for (const ProofSystemProfile& ps : profile.proof_systems) {
        const IQSAVEVerifier* verifier = GetQSAVEVerifier(ps.verifier_id);
        if (verifier == nullptr) {
            continue;
        }
        const std::vector<AuthMode> supported = verifier->SupportedAuthModes();
        // A verifier that advertises NO modes at all proves nothing sound.
        // No verifier of this library is one; the unit tests have doubles
        // that are (src/test/util). Permitted on regtest only: on any other
        // chain the empty capability set fails every declared mode.
        if (supported.empty()) {
            if (chain_type != ChainType::REGTEST) {
                return false;
            }
            continue;
        }
        for (AuthMode required : ps.direct_auth_modes) {
            if (std::find(supported.begin(), supported.end(), required) == supported.end()) {
                return false;
            }
        }
    }

    if (!IsKnownAggregationMode(profile.policy_limits.min_aggregation_mode)) {
        return false;
    }

    // Policy limits MUST be <= the corresponding consensus limits
    // (profile.h, "asserted at profile load"). Fail closed on any breach.
    const QSAVEConsensusLimits& c = profile.consensus_limits;
    const QSAVEPolicyLimits& p = profile.policy_limits;
    if (!PolicyWithinConsensus(p.max_bundle_bytes, c.max_bundle_bytes) ||
        !PolicyWithinConsensus(p.max_inputs_per_tx, c.max_inputs_per_tx) ||
        !PolicyWithinConsensus(p.max_proofs_per_tx, c.max_proofs_per_tx) ||
        !PolicyWithinConsensus(p.max_chunk_payload_bytes, c.max_chunk_payload_bytes) ||
        !PolicyWithinConsensus(p.max_spend_chunks_per_tx, c.max_spend_chunks_per_tx) ||
        !PolicyWithinConsensus(p.max_verify_cost_per_tx, c.max_verify_cost_per_tx)) {
        return false;
    }
    // max_verify_cost_per_package is bounded by the per-block consensus ceiling
    // (a package cannot exceed a block's verify budget).
    if (!PolicyWithinConsensus(p.max_verify_cost_per_package, c.max_verify_cost_per_block)) {
        return false;
    }

    // Cost table is non-empty (cost.h ComputedCost depends on it).
    if (profile.cost_table.empty()) {
        return false;
    }
    // QSAVE: structural piecewise_surcharge validation (the QSAVE protocol specification §Cost Table).
    // The cost-table lookup (cost.cpp) delegates
    // this to profile load: each entry's surcharge ranges MUST contiguously
    // cover [1, max_inputs_per_tx] with no gaps and no overlaps, and the top
    // range's last_claim_count MUST equal consensus_limits.max_inputs_per_tx.
    // Without this a too-low top range silently under-covers valid claim_counts
    // (rejecting valid bundles) and a gapped/overlapping table behaves
    // nondeterministically. Fail closed on any violation.
    {
        const uint32_t max_inputs = profile.consensus_limits.max_inputs_per_tx; // QSAVE
        if (max_inputs == 0) { // QSAVE: a profile must permit at least one input
            return false; // QSAVE
        }
        for (const QSAVECostTableEntry& cte : profile.cost_table) { // QSAVE
            if (cte.piecewise_surcharge.empty()) { // QSAVE
                return false; // QSAVE
            }
            // QSAVE: cost entries MUST be non-negative. A negative
            // fixed_cost / per_claim_cost / surcharge would make computed_cost
            // non-monotonic and let it SUBTRACT from the per-tx/per-block/
            // per-package/per-template DoS ceilings, bypassing the bound. This is
            // the fail-closed gatekeeper for the cost table; reject any negative.
            if (cte.fixed_cost < 0 || cte.per_claim_cost < 0) { // QSAVE
                return false; // QSAVE
            }
            // Ranges must start at claim_count 1 and be contiguous: each range's
            // first == previous range's last + 1; each range non-empty
            // (first <= last). Expect them in ascending order as authored.
            uint32_t expected_first = 1; // QSAVE
            for (const QSAVECostTableEntry::SurchargeRange& r : cte.piecewise_surcharge) { // QSAVE
                if (r.first_claim_count != expected_first || r.last_claim_count < r.first_claim_count) { // QSAVE
                    return false; // QSAVE: gap, overlap, or empty/out-of-order range
                }
                if (r.surcharge < 0) { // QSAVE: no negative surcharge
                    return false; // QSAVE
                }
                if (r.last_claim_count > max_inputs) { // QSAVE: must not exceed the consensus ceiling
                    return false; // QSAVE
                }
                expected_first = r.last_claim_count + 1; // QSAVE
            }
            // Top range must end exactly at max_inputs_per_tx (full coverage of
            // [1, max_inputs], top bound == CONSENSUS_MAX_QSAVE_INPUTS_PER_TX).
            if (cte.piecewise_surcharge.back().last_claim_count != max_inputs) { // QSAVE
                return false; // QSAVE
            }
        }
    }

    // The cost-table identifier is the hash of the table's content,
    // derived here from the validated table. It is never taken
    // from a name or supplied by the caller, so it cannot be substituted.
    profile.cost_table_id = ComputeCostTableId(profile);

    // The height at which advance registration ends (watermark_cutoff_height:
    // a value, never a rule).
    // The only watermark factor is the registered route. A
    // profile that has its lane must have it for the registry in force on this
    // chain and must carry that registry's watermark_cutoff_height; a profile without the lane
    // has no watermark factor and pins 0. Anything else is unknown.
    {
        const ProofSystemProfile* lane = profile.FindProofSystem(registered::REGISTERED_LANE_PROOF_SYSTEM_ID);
        if (lane != nullptr) {
            const std::shared_ptr<const registered::Registry> registry = registered::ActiveRegistry(chain_type);
            if (registry == nullptr || !registered::IsLaneOf(*lane, *registry) ||
                profile.watermark_cutoff_height != registry->watermark_cutoff_height) {
                return false;
            }
        } else if (profile.watermark_cutoff_height != 0) {
            return false;
        }
    }

    // All consistency checks passed: cache the spend magic and mark loaded.
    profile.spend_magic = ComputeSpendMagic(profile.network_id, profile.activation_id,
                                            profile.carrier_format_id);
    if (profile.spend_magic.size() != QSAVE_SPEND_MAGIC_BYTES) {
        return false;
    }

    // PROVISIONAL (the carrier may change): the paired-carrier values are present
    // exactly when the carrier kind selects them, and their scripts are
    // derived here from the finished identity.
    if (profile.carrier_kind == CarrierKind::PAIRED_PROOF_TX) {
        if (!profile.pair.has_value()) return false;
        if (profile.pair->program !=
            ComputePairCarrierProgram(profile.network_id, profile.activation_id, profile.carrier_format_id)) {
            return false;
        }
        if (!FinalizePairCarrierProfile(*profile.pair, profile.spend_magic)) return false;
    } else if (profile.carrier_kind == CarrierKind::OUTPUT_OP_RETURN) {
        if (profile.pair.has_value()) return false;
    } else {
        return false;
    }

    profile.loaded = true;
    return true;
}

//! The base of every profile this tree builds (the regtest profiles, the
//! development network's and the unit-test hook): identifiers, heights,
//! limits and caps, and NO proof system, cost row, auth mode or layout. The
//! lanes add those (registered::ApplyLane, ApplySeedProofLane). A base with
//! no lane does not validate (ValidateAndFinalizeProfile requires a proof
//! system), so a profile with no real verifier cannot load.
//!
//! The ids (network_id, activation_id, carrier_format_id, ...) are derived
//! deterministically from `network_id_seed`/`profile_name` so distinct
//! profiles never collide. cost_table_id is a hash of the table content,
//! derived in ValidateAndFinalizeProfile once the table is complete.
QSAVEProductionProfile BuildRegtestBaseProfile(const std::string& profile_name,
                                               const std::string& network_id_seed,
                                               int optional_height,
                                               int mandatory_height,
                                               const QSAVEConsensusLimits& consensus_limits,
                                               const QSAVEPolicyLimits& policy_limits)
{
    QSAVEProductionProfile profile;
    const std::string profile_suffix = "-" + profile_name;

    profile.profile_version = 1;
    profile.network_id = RegtestId(network_id_seed);
    profile.activation_id = RegtestId("activation" + profile_suffix);
    // Heights are supplied by the caller (LoadQSAVEProfile pins the resolved
    // heights of the arg surface again after the build).
    profile.qsave_optional_spend_height = optional_height;
    profile.qsave_mandatory_height = mandatory_height;
    profile.canonical_encoding_id = CanonicalEncodingId();
    profile.carrier_format_id = RegtestId("carrier-format" + profile_suffix);
    profile.test_vector_suite_id = RegtestId("test-vectors" + profile_suffix);

    // Consensus ceilings and policy ceilings are supplied by the caller; each
    // policy ceiling must be <= its consensus counterpart (asserted at load).
    profile.consensus_limits = consensus_limits;
    profile.policy_limits = policy_limits;

    // Soft-confiscation caps: v1 defaults (the QSAVE protocol specification, "Production Profile Shape").
    profile.dormant_unsupported_cap.absolute_btc_cap_satoshis = 5000000000000ULL; // 50000 BTC
    profile.dormant_unsupported_cap.fraction_of_total_supply_bps = 50;            // 0.5%
    profile.dormant_unsupported_cap.measurement_horizon_years = 5;
    profile.successor_at_risk_cap.absolute_btc_cap_satoshis = 5000000000000ULL;   // 50000 BTC
    profile.successor_at_risk_cap.fraction_of_total_supply_bps = 50;              // 0.5%
    profile.successor_at_risk_cap.measurement_extension_months = 6;

    return profile;
}

//! Consensus limits of the base profile (test values, not measured ones; the
//! seed lane raises the bundle and cost ceilings it needs).
QSAVEConsensusLimits RegtestBaseConsensusLimits()
{
    QSAVEConsensusLimits c;
    c.max_bundle_bytes = 100000;
    c.max_inputs_per_tx = 100;
    c.max_proofs_per_tx = 100;
    c.max_chunk_payload_bytes = 80;
    c.max_spend_chunks_per_tx = 2000;
    c.max_verify_cost_per_tx = 4000000;
    c.max_verify_cost_per_block = 80000000;
    return c;
}

//! Policy limits of the base profile (each <= its consensus counterpart).
QSAVEPolicyLimits RegtestBasePolicyLimits()
{
    QSAVEPolicyLimits p;
    p.max_bundle_bytes = 100000;
    p.max_inputs_per_tx = 100;
    p.max_carrier_outputs = 2000;
    p.max_proofs_per_tx = 100;
    p.max_chunk_payload_bytes = 80;
    p.max_spend_chunks_per_tx = 2000;
    p.max_verify_cost_per_tx = 4000000;
    p.max_verify_cost_per_package = 8000000;
    p.min_aggregation_mode = AggregationMode::PER_TRANSACTION;
    return p;
}

} // namespace

// =====================================================================
// LoadQSAVEProfile
// =====================================================================

void ApplyPairCarrier(QSAVEProductionProfile& profile, PairPlacement placement)
{
    profile.carrier_kind = CarrierKind::PAIRED_PROOF_TX;
    profile.carrier_format_id = ComputePairCarrierFormatId(
        profile.carrier_format_id, REGTEST_PAIR_CARRIER_WITNESS_VERSION, placement);
    QSAVEPairCarrierProfile pair;
    pair.witness_version = REGTEST_PAIR_CARRIER_WITNESS_VERSION;
    pair.placement = placement;
    pair.program = ComputePairCarrierProgram(profile.network_id, profile.activation_id,
                                             profile.carrier_format_id);
    profile.pair = std::move(pair);
    // One witness item per region: binding data, then proof payload.
    profile.consensus_limits.max_chunk_payload_bytes = profile.consensus_limits.max_bundle_bytes;
    profile.policy_limits.max_chunk_payload_bytes = profile.policy_limits.max_bundle_bytes;
}

void ApplySeedProofLane(QSAVEProductionProfile& profile)
{
    const struct {
        uint16_t id;
        const uint256& shape;
        const char* name;
        int64_t cost; //!< this shape's measured cost row
    } lanes[] = {
        {SEED_LANE_PROOF_SYSTEM_ID_P2WPKH, QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2WPKH(), "p2wpkh", SEED_LANE_PROOF_COST_P2WPKH},
        {SEED_LANE_PROOF_SYSTEM_ID_P2PKH, QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2PKH(), "p2pkh", SEED_LANE_PROOF_COST_P2PKH},
        {SEED_LANE_PROOF_SYSTEM_ID_P2SH_P2WPKH, QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2SH_P2WPKH(), "p2sh-p2wpkh", SEED_LANE_PROOF_COST_P2SH_P2WPKH},
        {SEED_LANE_PROOF_SYSTEM_ID_P2TR, QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2TR(), "p2tr", SEED_LANE_PROOF_COST_P2TR},
    };
    int64_t max_shape_cost{0};
    for (const auto& lane : lanes) {
        ProofSystemProfile ps;
        ps.proof_system_id = lane.id;
        ps.verifier_id = QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofVerifierId();
        ps.verifier_program_hash = SingleSHA256OfTag(std::string{"QSAVE/v1/seed-lane/verifier-program/"} + lane.name);
        ps.proof_shape_id = lane.shape;
        ps.aggregation_modes = {AggregationMode::PER_TRANSACTION};
        ps.production_aggregation_required = false;
        ps.proof_public_input_layout_hash = SingleSHA256OfTag(std::string{"QSAVE/v1/seed-lane/public-input-layout/"} + lane.name);
        ps.expected_proof_length = nullptr; // variable length; the verifier caps it per family (UnifiedMaxProofBytes)
        ps.direct_auth_modes = {AuthMode::HD_WALLET_ROOT};
        profile.proof_systems.push_back(ps);

        // A measured cost (profile.h SEED_LANE_PROOF_COST), so that the
        // per-block ceiling below bounds the time a block's proofs take.
        QSAVECostTableEntry entry;
        entry.verifier_id = ps.verifier_id;
        entry.proof_shape_id = ps.proof_shape_id;
        entry.aggregation_mode = AggregationMode::PER_TRANSACTION;
        entry.fixed_cost = 0;
        entry.per_claim_cost = lane.cost;
        max_shape_cost = std::max(max_shape_cost, lane.cost);
        QSAVECostTableEntry::SurchargeRange range;
        range.first_claim_count = 1;
        range.last_claim_count = profile.consensus_limits.max_inputs_per_tx;
        range.surcharge = 0;
        entry.piecewise_surcharge.push_back(range);
        profile.cost_table.push_back(entry);
    }

    if (std::find(profile.direct_auth_modes.begin(), profile.direct_auth_modes.end(),
                  AuthMode::HD_WALLET_ROOT) == profile.direct_auth_modes.end()) {
        profile.direct_auth_modes.push_back(AuthMode::HD_WALLET_ROOT);
        QSAVEPublicInputLayout layout;
        layout.layout_id = SingleSHA256OfTag("QSAVE/v1/seed-lane/layout-hd-wallet-root");
        layout.auth_mode = AuthMode::HD_WALLET_ROOT;
        profile.public_input_layouts.push_back(layout);
    }

    profile.consensus_limits.max_bundle_bytes = std::max(profile.consensus_limits.max_bundle_bytes, SEED_LANE_MAX_BUNDLE_BYTES);
    profile.policy_limits.max_bundle_bytes = std::max(profile.policy_limits.max_bundle_bytes, SEED_LANE_MAX_BUNDLE_BYTES);

    // Cost ceilings. One proof per transaction; a block's proofs are bounded
    // by the per-block ceiling, which ConnectBlock enforces as a consensus
    // rule (CheckQSAVEBlockCost) and the block assembler respects. Relay takes
    // one pair at a time (a package of two transactions).
    profile.consensus_limits.max_verify_cost_per_tx = std::max(profile.consensus_limits.max_verify_cost_per_tx, max_shape_cost);
    profile.consensus_limits.max_verify_cost_per_block = SEED_LANE_MAX_BLOCK_COST;
    profile.policy_limits.max_verify_cost_per_tx = std::max(profile.policy_limits.max_verify_cost_per_tx, max_shape_cost);
    profile.policy_limits.max_verify_cost_per_package = std::max(profile.policy_limits.max_verify_cost_per_package, 2 * max_shape_cost);
}

std::optional<QSAVEProductionProfile> LoadQSAVEProfile(const CChainParams& params)
{
    // QSAVE: chain/
    // profile selector. The resolved args come from the single process-wide QSAVE
    // arg surface node::GetQSAVEArgs() (published by init.cpp before the first
    // cached load; the UNSET default has enabled=true so every test path still
    // loads the regtest profile). A chain/profile pair that is not pinned returns
    // std::nullopt, leaving mandatory QSAVE disabled and all verifier ids
    // unresolved (the fail-closed default).
    const node::QSAVEArgs& a = node::GetQSAVEArgs();
    if (!a.enabled) {
        return std::nullopt;
    }

    const ChainType chain_type = params.GetChainType();

    // QSAVE: NOTHING loads on mainnet. This is the
    // first statement after the enable check on purpose: no profile name, no
    // argument and no later edit to the selector below can reach mainnet
    // without removing this line. qsave_mainnet_tests holds it.
    if (chain_type == ChainType::MAIN) {
        return std::nullopt;
    }

    // Resolve the effective profile name: an explicit -qsaveprofile wins; an empty
    // name means "use the compiled default for the active chain".
    std::string profile_name = a.profile_name;
    if (profile_name.empty()) {
        switch (chain_type) {
        case ChainType::REGTEST:
            profile_name = REGTEST_DEFAULT_PROFILE_NAME;
            break;
        case ChainType::MAIN:
        case ChainType::TESTNET:
        case ChainType::SIGNET:
        case ChainType::TESTNET4:
            // No operational profile is pinned for production chains in this
            // checkout (their externally-audited profile bytes are out of scope);
            // fail closed.
            return std::nullopt;
        }
    }

    // The profiles pinned here: the regtest default, the regtest lanes
    // profile, the regtest test profile (regtest-recovery-v01) and the
    // development network's. Any other (chain, profile) pair is rejected
    // (fail closed), so a misnamed -qsaveprofile cannot silently load the
    // wrong consensus values. regtest-stk1-v06 and
    // regtest-stk1-v07 are not names here and load nothing, also
    // when a caller sets the name directly.
    // regtest-seedproof-v01 (the profile of the STK2
    // scaffold verifier) is not a name here either;
    // the scaffold is a test double in src/test/util and its unit suite builds
    // its own profile by hand.
    //
    // regtest-recovery-v01: the test profile on the OP_RETURN carrier (or the
    // pair, by -qsavecarrierkind=pair) that keeps the test switches. Its
    // proof systems are the registered lane when a registry is in force and
    // the seed lanes under -qsaveseedlane; with neither it has no proof
    // system, does not validate, and the load fails closed.
    const bool recovery_profile = (profile_name == "regtest-recovery-v01");
    // QSAVE development network: the one
    // profile that loads off regtest. It loads on a signet whose chain
    // parameters were built as the devnet (custom challenge, signalled
    // activation; kernel/chainparams.cpp) and nowhere else.
    const Consensus::Params& chain_consensus = params.GetConsensus();
    const bool devnet_chain =
        chain_type == ChainType::SIGNET && chain_consensus.signet_blocks &&
        chain_consensus.signet_challenge != DefaultSignetChallenge() &&
        chain_consensus.qsave_activation_mode == Consensus::Params::QSAVEActivationMode::SIGNALLED &&
        chain_consensus.qsave_optional_spend_height != std::numeric_limits<int>::max();
    const bool devnet_profile = devnet_chain && (profile_name == QSAVEDevnet::PROFILE_NAME);
    // QSAVE integration: a regtest profile built on the real
    // lanes only. Its proof systems are the registered route (a registry must
    // be in force) and the four seed-proof families; its carrier is the
    // paired proof transaction (PROVISIONAL: the carrier may change, but the
    // seed proof has no other); its recovery routes 1 and 2 are the two real
    // release verifiers.
    const bool lanes_profile = (profile_name == "regtest-qsave-lanes-v01");
    // QSAVE integration: the regtest default. Composed as the lanes
    // profile is, under its own name: the seed lanes always, the registered
    // lane when a registry is in force, the paired carrier. Unlike the lanes
    // profile it loads with no registry (every upstream functional test
    // starts a bare regtest node); recovery route 1 then stays on the
    // verifier that refuses every release (registered/lane.h
    // LaneReleaseGuardVerifierId).
    const bool default_profile = (profile_name == REGTEST_DEFAULT_PROFILE_NAME);
    const bool regtest_profile = chain_type == ChainType::REGTEST &&
        (recovery_profile || lanes_profile || default_profile);
    if (!regtest_profile && !devnet_profile) {
        return std::nullopt;
    }

    // QSAVE (canonical contract): ParseQSAVEArgs is the single height authority.
    // The resolved heights in node::GetQSAVEArgs() are the explicit args when an
    // override was permitted (regtest), otherwise the compiled chain default.
    // Use them directly here; do NOT re-seed from Consensus::Params. The
    // builder takes them as arguments and they are pinned again below.
    const int optional_height =
        a.optional_height.value_or(params.GetConsensus().qsave_optional_spend_height);
    const int mandatory_height =
        a.mandatory_height.value_or(params.GetConsensus().qsave_mandatory_height);

    // One base for every profile: identifiers under the profile's own name,
    // the base limits and caps, no proof system. The lanes are added below.
    // The development network's network id is bound to its signet challenge,
    // so two devnets with different challenges have different profile
    // hashes. Limits are test values, not measured ones (the seed lane's cost
    // rows are the measured ones).
    QSAVEProductionProfile profile = BuildRegtestBaseProfile(
        profile_name,
        /*network_id_seed=*/devnet_profile ? "signet-devnet/" + HexStr(chain_consensus.signet_challenge) : std::string{"network"},
        optional_height, mandatory_height,
        RegtestBaseConsensusLimits(), RegtestBasePolicyLimits());

    // The profile's height fields are the resolved heights from the arg surface,
    // which ARE the authoritative heights (ParseQSAVEArgs resolved them from the
    // explicit args or the compiled chain default). Pin them on the profile so the
    // startup self-check and the consensus/policy/miner/RPC gates agree.
    profile.qsave_optional_spend_height = optional_height;
    profile.qsave_mandatory_height = mandatory_height;

    // The optional-stage switch (PROVISIONAL): -qsaveoptionalmode=relay.
    if (a.optional_relay_only) {
        profile.optional_stage_mode = OptionalStageMode::RELAY_ONLY_BEFORE_ENFORCEMENT;
    }

    // Integration: the registered route (QD5 Profile S) is a lane of the
    // profile exactly when a registry is in force on this chain. The registry
    // is put in force at startup, before the first load (init.cpp).
    if (const std::shared_ptr<const registered::Registry> registry = registered::ActiveRegistry(chain_type)) {
        registered::ApplyLane(profile, *registry);
    }

    // Integration: the seed-derivation factor (-qsaveseedlane). Before the
    // carrier switch, which takes the chunk ceiling from the bundle ceiling.
    // The two profiles built on the real lanes only (regtest-qsave-lanes-v01
    // and the development network's) need a registry in force.
    const bool real_lanes_only = lanes_profile || devnet_profile;
    if (real_lanes_only && registered::ActiveRegistry(chain_type) == nullptr) {
        return std::nullopt;
    }
    // Fixed in the shipping profiles (the arg parser
    // refuses the same with a message; this is the loader failing closed):
    // the rules are consensus from the optional height, and every registry
    // entry is SLH-DSA-SHA2-128s. The proof transaction is immediately
    // after its spend: placement "later" is not one of the fixed values.
    // The regtest default takes the same fixed values (it differs from the
    // lanes profile in one thing: it loads with no registry).
    const bool fixed_values = real_lanes_only || default_profile;
    if (fixed_values) {
        if (a.optional_relay_only) return std::nullopt;
        if (a.pair_placement_later) return std::nullopt;
        if (const std::shared_ptr<const registered::Registry> registry = registered::ActiveRegistry(chain_type)) {
            for (const registered::RegistryEntry& e : registry->entries) {
                if (e.parameter_set != SHIPPING_SLHDSA_PARAMETER_SET) return std::nullopt;
                // The multisignature second
                // factor is admitted. A shipping profile's registry
                // entry may list source profile 0x02 (multisignature signer
                // records) beside 0x01, or leave it out; nothing here
                // refuses either (registered/multisig_factor.h
                // RegistryAdmitsMultisig reads the list).
            }
        }
    }
    if (a.seed_lane || fixed_values) {
        ApplySeedProofLane(profile);
    }

    // PROVISIONAL (the carrier may change): -qsavecarrierkind=pair selects the paired
    // proof transaction; the default is the OP_RETURN carrier.
    if (a.carrier_pair || fixed_values) {
        ApplyPairCarrier(profile, a.pair_placement_later ? PairPlacement::ANYWHERE_LATER
                                                         : PairPlacement::IMMEDIATELY_AFTER);
    }

    // Fail closed if the assembled profile is not internally consistent or
    // carries an unknown value.
    if (!ValidateAndFinalizeProfile(profile, chain_type)) {
        return std::nullopt;
    }

    // Recovery is part of the base rule: the
    // universal classifier is the only mandatory path, so EVERY loaded profile
    // carries the recovery extension. (Only regtest profiles load in this
    // checkout; the recovery profile is regtest-only.) An extension that fails
    // to build or validate fails the WHOLE load (nullopt); init.cpp turns an
    // explicitly selected nullopt into a startup error rather than silently
    // disabling QSAVE.
    {
        std::optional<recovery::QSAVERecoveryProfile> rec;
        if (a.pool_control.empty() && fixed_values) {
            // In a shipping profile an owner
            // with a valid second factor takes a coin back while a pool
            // release of it is pending. The default control structure of a
            // fixed-value profile therefore has the switch on (it has one
            // level with no delay, so it has no pending state for the switch
            // to act on; the value is what the profile commits to). The test
            // profiles keep the default with the switch off.
            recovery::PoolControl control = recovery::RegtestDefaultPoolControl();
            control.owner_beats_pending = 1;
            rec = recovery::BuildRegtestRecoveryProfileWithControl(profile, control);
        } else if (a.pool_control.empty()) {
            rec = recovery::BuildRegtestRecoveryProfile(profile);
        } else {
            // -qsavepoolcontrol (regtest only): the control structure is data.
            // Bytes that do not decode fail the load, like any other
            // inconsistent profile value.
            const std::optional<recovery::PoolControl> control = recovery::DecodePoolControl(a.pool_control);
            if (!control.has_value()) return std::nullopt;
            rec = recovery::BuildRegtestRecoveryProfileWithControl(profile, *control);
        }
        if (rec.has_value()) {
            // The route verifiers, one rule for every profile. The builder
            // pins both routes to the verifier that refuses every release
            // (registered/lane.h LaneReleaseGuardVerifierId). Route 1 (the
            // pre-committed route) goes to the registered route's release
            // verifier exactly when the profile has the registered lane.
            // The route rule ids are unchanged. Hashes are derived again.
            if (const std::shared_ptr<const registered::Registry> registry = registered::ActiveRegistry(chain_type);
                registry != nullptr && profile.FindProofSystem(registered::REGISTERED_LANE_PROOF_SYSTEM_ID) != nullptr &&
                !rec->routes.empty() && rec->routes[0].route_number == 1) {
                rec->routes[0].verifier_id = registered::LaneReleaseVerifierId(registry->hash);
                recovery::FinalizeRecoveryProfileHashes(*rec, profile);
            }
            // Route 2 (the release-proved route; recovery/routes/seed_release.h) goes to the seed-proof release
            // verifier exactly when the profile has the seed lanes.
            if (recovery::ProfileHasSeedLane(profile) && rec->routes.size() >= 2 && rec->routes[1].route_number == 2) {
                rec->routes[1].verifier_id = recovery::SeedReleaseVerifierId();
                recovery::FinalizeRecoveryProfileHashes(*rec, profile);
            }
        }
        // Shipping profiles: the pool's veto rule is the confirmed veto and
        // nothing else: no removal of a veto holder by the others (it would
        // let a captured majority disarm the rest), no other bit; and the
        // pool's Profile S entry is SLH-DSA-SHA2-128s. Fail closed: no profile.
        // Shipping profiles: owner beats
        // pending is on. A control structure given as data with the switch
        // off is refused, like the other fixed values.
        if (rec.has_value() && fixed_values) {
            if (!rec->control.ShippingVetoRule()) return std::nullopt;
            if (!rec->control.ShippingOwnerRule()) return std::nullopt;
            if (rec->control.pq_entry.parameter_set != SHIPPING_SLHDSA_PARAMETER_SET) return std::nullopt;
        }
        std::string rec_error;
        if (!rec.has_value() || !recovery::ValidateRecoveryProfile(*rec, profile, rec_error)) {
            return std::nullopt;
        }
        profile.recovery = std::move(*rec);
    }

    return profile;
}

// =====================================================================
// Universal coverage
// =====================================================================

namespace {
//! The script class of a single-key source family (QD4 section 9), the
//! numbering both the registered route's locator and the seed proof use.
std::optional<PrevoutScriptType> ScriptClassOfSourceFamily(uint8_t family)
{
    switch (family) {
    case 0x00: return PrevoutScriptType::P2PKH;
    case 0x01: return PrevoutScriptType::P2SH_P2WPKH;
    case 0x02: return PrevoutScriptType::P2WPKH;
    case 0x03: return PrevoutScriptType::P2TR;
    }
    return std::nullopt;
}
} // namespace

FactorPathKind DeclaredFactorPath(const QSAVEProductionProfile& profile, PrevoutScriptType type)
{
    bool multisig{false};
    for (const ProofSystemProfile& ps : profile.proof_systems) {
        if (ps.proof_system_id == registered::REGISTERED_LANE_PROOF_SYSTEM_ID) {
            // The families the spend verifier takes (spend_verifier.cpp, step 3).
            for (unsigned family = 0; family <= registered::MAX_SINGLE_KEY_SOURCE_FAMILY; ++family) {
                if (ScriptClassOfSourceFamily(static_cast<uint8_t>(family)) == type) return FactorPathKind::SINGLE_KEY;
            }
            if (profile.registered_lane_takes_multisig && registered::IsLaneMultisigType(type)) multisig = true;
        } else if (ps.verifier_id == QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofVerifierId()) {
            // The one family whose shape this lane pins: the adapter refuses
            // a descriptor of any other shape for a script.
            for (unsigned family = 0; family <= 0xff; ++family) {
                const std::optional<PrevoutScriptType> cls = ScriptClassOfSourceFamily(static_cast<uint8_t>(family));
                if (!cls.has_value()) break;
                const uint256* shape = QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeFor(static_cast<seedproof::SourceFamily>(family));
                if (shape != nullptr && *shape == ps.proof_shape_id && *cls == type) return FactorPathKind::SINGLE_KEY;
            }
        }
        // Any other verifier: nothing is claimed for it.
    }
    return multisig ? FactorPathKind::MULTISIG_ONLY : FactorPathKind::NONE;
}

bool HasDeclaredFactorPath(const QSAVEProductionProfile& profile, PrevoutScriptType type)
{
    return DeclaredFactorPath(profile, type) != FactorPathKind::NONE;
}

std::vector<PrevoutScriptType> ScriptTypesWithMultisigFactorOnly(const QSAVEProductionProfile& profile)
{
    std::vector<PrevoutScriptType> out;
    for (PrevoutScriptType type : UniversalScopeScriptTypes()) {
        if (DeclaredFactorPath(profile, type) == FactorPathKind::MULTISIG_ONLY) out.push_back(type);
    }
    return out;
}

std::vector<PrevoutScriptType> ScriptTypesWithoutFactorPath(const QSAVEProductionProfile& profile)
{
    std::vector<PrevoutScriptType> out;
    for (PrevoutScriptType type : UniversalScopeScriptTypes()) {
        if (!HasDeclaredFactorPath(profile, type)) out.push_back(type);
    }
    return out;
}

bool HasRecoveryPath(const QSAVEProductionProfile& profile, PrevoutScriptType type)
{
    if (!profile.recovery.has_value()) return false;
    // UNIVERSAL_UNMIGRATED is the only scope mode: every class in the
    // universal scope may enter recovery. A future narrower mode must answer
    // per class here, and the guard below then names any class it leaves out.
    if (profile.recovery->scope_mode != recovery::RecoveryScopeMode::UNIVERSAL_UNMIGRATED) return false;
    const std::vector<PrevoutScriptType>& scope = UniversalScopeScriptTypes();
    return std::find(scope.begin(), scope.end(), type) != scope.end();
}

bool CheckFactorOrRecoveryCoverage(const QSAVEProductionProfile& profile, std::string& error)
{
    // "Finite" = any height other than the never-enforce sentinel.
    if (profile.qsave_mandatory_height == std::numeric_limits<int32_t>::max()) return true;
    if (!profile.recovery.has_value()) {
        error = "QSAVE enforcement height is finite but the profile carries no recovery "
                "profile: a spend without a factor would have no valid form; refusing to start";
        return false;
    }
    for (PrevoutScriptType type : UniversalScopeScriptTypes()) {
        if (HasDeclaredFactorPath(profile, type) || HasRecoveryPath(profile, type)) continue;
        error = strprintf("QSAVE enforcement height is finite but script class %s has neither a "
                          "factor path nor a recovery path; refusing to start",
                          ScriptClassName(type));
        return false;
    }
    return true;
}

// =====================================================================
// Activation parameters
// =====================================================================

bool CheckQSAVEActivationParams(const Consensus::Params& consensus, std::string& error)
{
    if (consensus.qsave_activation_mode != Consensus::Params::QSAVEActivationMode::SIGNALLED) return true;

    const Consensus::BIP9Deployment& dep{consensus.vDeployments[Consensus::DEPLOYMENT_QSAVE]};
    const int optional_height{consensus.qsave_optional_spend_height};
    const int64_t period{dep.period};
    const int64_t threshold{dep.threshold};

    if (dep.nStartTime == Consensus::BIP9Deployment::NEVER_ACTIVE ||
        dep.nStartTime == Consensus::BIP9Deployment::ALWAYS_ACTIVE) {
        error = "QSAVE activation: mode 'signalled' needs a real signalling start, not never-active or always-active";
        return false;
    }
    if (dep.nTimeout != Consensus::BIP9Deployment::NO_TIMEOUT) {
        error = "QSAVE activation: mode 'signalled' takes no clock timeout; the decision block at the optional height is the timeout";
        return false;
    }
    if (period < 1) {
        error = "QSAVE activation: signalling period must be at least 1 block";
        return false;
    }
    // The rule is "a majority of the hash power": more than half of a period.
    if (threshold > period || 2 * threshold <= period) {
        error = strprintf("QSAVE activation: threshold %d must be more than half of the period %d and no more than the period", threshold, period);
        return false;
    }
    if (optional_height == std::numeric_limits<int>::max()) {
        error = "QSAVE activation: mode 'signalled' needs a finite optional height";
        return false;
    }
    if (optional_height % period != 0) {
        error = strprintf("QSAVE activation: optional height %d is not a multiple of the signalling period %d", optional_height, period);
        return false;
    }
    // Period 0 is DEFINED, a later period signals, the next is LOCKED_IN, and
    // only the one after that can be ACTIVE: three whole periods at least.
    if (optional_height < 3 * period) {
        error = strprintf("QSAVE activation: optional height %d is below three signalling periods (%d); the deployment could never lock in in time", optional_height, 3 * period);
        return false;
    }
    if (dep.min_activation_height != optional_height) {
        error = strprintf("QSAVE activation: version-bits min_activation_height %d must equal the optional height %d", dep.min_activation_height, optional_height);
        return false;
    }
    return true;
}


// =====================================================================
// StartupCheckQSAVEProfile
// =====================================================================

bool StartupCheckQSAVEProfile(const CChainParams& params,
                             const std::optional<QSAVEProductionProfile>& profile,
                             std::string& error)
{
    // No profile for this chain: mandatory QSAVE is disabled, nothing to assert.
    // This is the fail-closed default for production chains pre-activation.
    if (!profile.has_value()) {
        return true;
    }

    // QSAVE: no profile may run on mainnet, however
    // it was obtained. The loader already returns none there; this refuses a
    // profile handed in from anywhere else.
    if (params.GetChainType() == ChainType::MAIN) {
        error = "QSAVE: no profile may be loaded on mainnet in this release; refusing to start";
        return false;
    }

    // Activation parameters (mode SIGNALLED): the common switch-on needs them
    // consistent with the profile's heights.
    if (!CheckQSAVEActivationParams(params.GetConsensus(), error)) {
        return false;
    }

    const QSAVEProductionProfile& p = *profile;

    // A profile that did not finalize (loaded == false) must never have been
    // returned by LoadQSAVEProfile; treat it as a fatal inconsistency.
    if (!p.loaded) {
        error = "QSAVE profile failed to load (not finalized); refusing to start with QSAVE enabled";
        return false;
    }

    // Height ordering: qsave_mandatory_height >=
    // qsave_optional_spend_height >= earliest possible DEPLOYMENT_QSAVE ACTIVE
    // height.
    if (p.qsave_optional_spend_height < 0) {
        error = "QSAVE qsave_optional_spend_height must be non-negative";
        return false;
    }
    if (p.qsave_mandatory_height < p.qsave_optional_spend_height) {
        error = "QSAVE qsave_mandatory_height must be >= qsave_optional_spend_height";
        return false;
    }
    // QSAVE: lower-bound ordering clause:
    // qsave_optional_spend_height >= earliest height at which DEPLOYMENT_QSAVE
    // can be ACTIVE for this chain. DEPLOYMENT_QSAVE is a BIP9 versionbits
    // deployment, so its actual ACTIVE height depends on miner signalling
    // (period/threshold) and is not statically computable at startup. BIP9
    // does, however, guarantee that a deployment can NEVER be ACTIVE below its
    // configured min_activation_height. We therefore assert against that hard,
    // statically-known floor (a necessary condition for the full clause): the
    // optional spend stage must not begin before the deployment could possibly
    // have activated. params.GetConsensus() exposes the deployment.
    const Consensus::Params& consensus = params.GetConsensus(); // QSAVE
    const int qsave_min_activation_height =
        consensus.vDeployments[Consensus::DEPLOYMENT_QSAVE].min_activation_height; // QSAVE
    if (p.qsave_optional_spend_height < qsave_min_activation_height) { // QSAVE
        error = "QSAVE qsave_optional_spend_height must be >= DEPLOYMENT_QSAVE min_activation_height"; // QSAVE
        return false; // QSAVE
    }
    // QSAVE: the profile heights MUST equal the Consensus::Params
    // heights (the single gating source). LoadQSAVEProfile seeds them so this holds
    // for regtest; for a future production profile (deserialized from a different
    // source) this catches any divergence between the advisory profile copy and
    // the authoritative consensus heights. Fail closed on mismatch.
    if (p.qsave_optional_spend_height != consensus.qsave_optional_spend_height ||
        p.qsave_mandatory_height != consensus.qsave_mandatory_height) {
        error = "QSAVE profile activation heights disagree with Consensus::Params";
        return false;
    }

    // Policy <= consensus. Already enforced at load, re-asserted here so
    // the self-check is self-contained and a hand-edited profile cannot slip
    // through.
    const QSAVEConsensusLimits& c = p.consensus_limits;
    const QSAVEPolicyLimits& pol = p.policy_limits;
    const bool policy_ok =
        pol.max_bundle_bytes <= c.max_bundle_bytes &&
        pol.max_inputs_per_tx <= c.max_inputs_per_tx &&
        pol.max_proofs_per_tx <= c.max_proofs_per_tx &&
        pol.max_chunk_payload_bytes <= c.max_chunk_payload_bytes &&
        pol.max_spend_chunks_per_tx <= c.max_spend_chunks_per_tx &&
        pol.max_verify_cost_per_tx <= c.max_verify_cost_per_tx &&
        pol.max_verify_cost_per_package <= c.max_verify_cost_per_block;
    if (!policy_ok) {
        error = "QSAVE policy limits exceed consensus limits";
        return false;
    }

    // Verifier-existence-before-mandatory. A chain that can
    // enforce mandatory QSAVE (qsave_mandatory_height set to a real height) MUST
    // have a registered verifier for every pinned proof system's verifier_id.
    //
    // We treat qsave_mandatory_height == 0 as "no real mandatory height pinned"
    // for production chains only (production chains use a sentinel; see the
    // LoadQSAVEProfile TODO). On regtest, mandatory may be 0 by design, so
    // this requirement is not applied there; the per-system capability check
    // at load (ValidateAndFinalizeProfile) applies on every chain.
    if (params.GetChainType() != ChainType::REGTEST) {
        const bool mandatory_pinned = p.qsave_mandatory_height > 0;
        if (mandatory_pinned) {
            for (const ProofSystemProfile& ps : p.proof_systems) {
                const IQSAVEVerifier* verifier = GetQSAVEVerifier(ps.verifier_id);
                if (verifier == nullptr) {
                    error = "QSAVE mandatory activation requires a registered production "
                            "verifier for the profile's verifier_id (none found)";
                    return false;
                }
                // QSAVE: the
                // pinned verifier must be ABLE to prove every auth mode ITS
                // proof system declares. If a system declares a mode (e.g.
                // HD_WALLET_ROOT) its verifier cannot satisfy, the profile
                // would declare a factor path that no spend of that class
                // could satisfy. Cross-check capability PER SYSTEM (not the
                // profile union: a profile with several lanes pairs
                // specialised verifiers) and fail closed BEFORE such a
                // profile can ever be pinned.
                const std::vector<AuthMode> supported = verifier->SupportedAuthModes();
                for (AuthMode required : ps.direct_auth_modes) {
                    if (std::find(supported.begin(), supported.end(), required) == supported.end()) {
                        error = "QSAVE mandatory activation: the pinned verifier does not "
                                "support an auth mode its proof system declares (no spend of "
                                "those outputs could present that factor); refusing to enable mandatory QSAVE";
                        return false;
                    }
                }
            }

        }
    }

    // Universal coverage guard. Under the
    // universal classifier every in-scope script class has a valid spend
    // form. On EVERY chain, a finite enforcement height requires that each
    // in-scope script class has a factor path or a recovery path, and the
    // node refuses to start otherwise.
    if (!CheckFactorOrRecoveryCoverage(p, error)) {
        return false;
    }

    // QSAVE protective recovery: startup battery for a loaded recovery extension — regtest-only
    // refusal, structural re-validation, and registry resolvability for every
    // enabled route's verifier/rule id and the PQ-quorum lane (registration ran
    // in init.cpp or the unit-test fixture before this check).
    if (profile.has_value() && profile->recovery.has_value()) {
        // The recovery extension runs on regtest and on the QSAVE development
        // network (a custom signet). On the devnet the route verifiers are the
        // real release verifiers (the registered route and the seed proof).
        const bool devnet = params.GetChainType() == ChainType::SIGNET &&
            params.GetConsensus().signet_challenge != DefaultSignetChallenge() &&
            params.GetConsensus().qsave_activation_mode == Consensus::Params::QSAVEActivationMode::SIGNALLED;
        if (params.GetChainType() != ChainType::REGTEST && !devnet) {
            error = "QSAVE recovery profile is regtest-only in this checkout";
            return false;
        }
        std::string rec_error;
        if (!recovery::ValidateRecoveryProfile(*profile->recovery, *profile, rec_error)) {
            error = rec_error;
            return false;
        }
        for (const recovery::QSAVERecoveryRouteConfig& route : profile->recovery->routes) {
            if (!route.enabled) continue;
            // The route's proof verifier is resolved by the profile's
            // verifier id in the recovery proof verifier registry.
            if (recovery::GetRecoveryProofVerifier(route.verifier_id) == nullptr) {
                error = "QSAVE recovery route " + std::to_string(route.route_number) + " verifier id is not registered";
                return false;
            }
        }
        if (recovery::GetPoolAuthVerifier(profile->recovery->pq_quorum_verifier_id) == nullptr) {
            error = "QSAVE recovery pool verifier id is not registered";
            return false;
        }
        for (const QSAVENativePathEntry& entry : profile->recovery->native_registry) {
            if (GetQSAVENativePathRule(entry.output_and_executed_path_rule_hash) == nullptr) {
                error = "QSAVE native-path registry entry names a path rule that is not registered";
                return false;
            }
            if (GetQSAVEVerifier(entry.verifier_id) == nullptr) {
                error = "QSAVE native-path registry entry names a verifier that is not registered";
                return false;
            }
        }
    }

    return true;
}

// =====================================================================
// Protective recovery: regtest-recovery-v01 factory + structural validation.
// The pinned
// values reproduce contrib/qsave-recovery/profile_pins.v1.json, generated by
// the independent Python reimplementation gen_profile_pins.py;
// qsave_recovery_profile_cost_tests asserts byte-for-byte agreement.
// =====================================================================

namespace recovery {
namespace {

//! TaggedHash(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg), wire
//! order (the QSAVE protocol specification construction), local like SingleSHA256OfTag
//! because this module depends only on crypto/sha256.h.
uint256 RecoveryTaggedHash(const std::string& tag, const std::vector<unsigned char>& msg)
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

void AppendBytes(std::vector<unsigned char>& out, const unsigned char* p, size_t n)
{
    out.insert(out.end(), p, p + n);
}
void AppendU256(std::vector<unsigned char>& out, const uint256& v) { AppendBytes(out, v.begin(), 32); }
void AppendU8(std::vector<unsigned char>& out, uint8_t v) { out.push_back(v); }
void AppendU16(std::vector<unsigned char>& out, uint16_t v)
{
    out.push_back(v & 0xff);
    out.push_back((v >> 8) & 0xff);
}
void AppendU32(std::vector<unsigned char>& out, uint32_t v)
{
    for (int i = 0; i < 4; ++i) out.push_back((v >> (8 * i)) & 0xff);
}
void AppendI64(std::vector<unsigned char>& out, int64_t v)
{
    const auto u = static_cast<uint64_t>(v);
    for (int i = 0; i < 8; ++i) out.push_back((u >> (8 * i)) & 0xff);
}

//! Minimal local hex decode (inputs are compile-time pinned constants).
std::vector<unsigned char> HexToBytes(const char* hex)
{
    const auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    std::vector<unsigned char> out;
    for (const char* p = hex; p[0] != '\0' && p[1] != '\0'; p += 2) {
        const int hi = nib(p[0]), lo = nib(p[1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back(static_cast<unsigned char>((hi << 4) | lo));
    }
    return out;
}

//! The ten pinned classical group keys (profile_pins.v1.json classical_groups;
//! derivation recipe: gen_profile_pins.py derive_group_key(), all attempt 0).
//! Consensus code carries public keys alone.
const char* const kRecoveryPoolKeys[5] = {
    "03fccd9f6066005ebd3622f7ecac108cde530868c481c1661cc29082fb9271b6b8",
    "02128d99e53b8224354309833938c64d247005a51cde1413aec952687fa29f1960",
    "0307f1a4686dcbd12d072eca8cdf610e98b4c42ef2bd024b1152bee08980361ff2",
    "022b7bae0467186dbf7f197b9861a250ec14c2e762f339a28301b9a38b56f1b799",
    "03b1485f17f9fe4be507725bd5a4095ac954742acaeb914b8a049644d5c79ac707",
};
const char* const kSupervisorPoolKeys[5] = {
    "03a71dee7fc882d426cbcd3a1cecbc599a00ad46adffd3769a8c707f3e92745935",
    "034a5a66ee34d2c487b9a33910c3cba2a17c2c65fdfb68ba0c1a7f4a1504cb9db5",
    "03a10c878be8f25ab24bc45ed646cebeaa8e0dd9d9071f9a8fd12a73283977f274",
    "02ddc27604056f8b46c933bd1d5758ee241a29b95fea545f8864f57f77f140adc7",
    "023e9a0349fda37b36df071f5e6c7460d6e24fe2dab8170e3e28bf093ff7c6df57",
};

bool ParsePinnedKeys(const char* const (&hex)[5], std::vector<CPubKey>& out)
{
    out.clear();
    for (const char* h : hex) {
        const std::vector<unsigned char> raw = HexToBytes(h);
        if (raw.size() != CPubKey::COMPRESSED_SIZE) return false;
        CPubKey key(raw.begin(), raw.end());
        if (!key.IsFullyValid()) return false;
        out.push_back(key);
    }
    return true;
}

//! Profile S key hashes of the ten regtest keyholders, in the order of the
//! two key lists above: TH("QD4/v1/authority", 0x03 || public key) of the
//! SLH-DSA-SHA2-128s key that test/util/qsave_pool.h derives for each holder
//! (TestPoolPqKey). The parameter set is a TEST CHOICE. The
//! secret keys exist only in test code; qsave_pool_control_tests asserts
//! that the derivation gives these hashes.
const char* const kRecoveryPoolPqKeyHashes[5] = {
    "2b86f634fdbe8934e32960f4fd9b9902889b94a7d08b4c1bc3ba5a058d562d01",
    "9af208a119bd6d9d64b721da1781cfd28052a2a25a1e92721af8f01c5e90f550",
    "825d463f6254f1fc12e7876730e739b82ba1a6b425b96c10b8a22f6d281ec069",
    "fc6f0142d4dbef2281a15eacd893a0d37c7517098d5c71c93f4e2383f24697ee",
    "6f1b1c9e3b126b9565a176de6cce2c30e2746d902b2556ffc1a0fd79e7ab1662",
};
const char* const kSupervisorPoolPqKeyHashes[5] = {
    "651abb53c1052ad59f6d9755850c7043db2e0ee32a0f203d4f06bd6e26494ffe",
    "5b47397853772db1a9e8036d208f782519797d77f4445daf1c7cad685ce331a1",
    "dd43ba7e3f91fe70fb82a09426af5e3283a9c492919b0b23cfc801ac68aa1bf9",
    "2f8e6c27650e143d3f63de2a449ab20260b8fd112b9d13f3c53e79c7c461ea17",
    "0c149cea9ff74dc8baa596793d21a20bb824f210a8313c4f13368e37d3cbe5bf",
};

bool BuildPinnedGroup(const char* const (&key_hex)[5], const char* const (&hash_hex)[5], uint8_t threshold, PoolGroup& out)
{
    std::vector<CPubKey> keys;
    if (!ParsePinnedKeys(key_hex, keys)) return false;
    out.threshold = threshold;
    out.members.clear();
    for (size_t i = 0; i < 5; ++i) {
        const std::vector<unsigned char> raw = HexToBytes(hash_hex[i]);
        PoolMember m;
        m.classical = keys[i];
        if (raw.size() == 32) std::copy(raw.begin(), raw.end(), m.pq_key_hash.begin());
        out.members.push_back(m);
    }
    return true;
}

std::optional<QSAVERecoveryProfile> BuildImpl(const QSAVEProductionProfile& base,
                                              uint32_t delay_blocks,
                                              const PoolControl* control = nullptr)
{
    const std::string name = "regtest-recovery-v01";
    QSAVERecoveryProfile rec;

    std::vector<unsigned char> name_bytes(name.begin(), name.end());
    rec.recovery_profile_id = RecoveryTaggedHash("QSAVE/recovery/profile-id/v1", name_bytes);
    rec.recovery_policy_id = RecoveryTaggedHash("QSAVE/recovery/policy-id/v1", name_bytes);
    // The registry, policy, profile and deployment hashes are hashes of
    // content, filled by FinalizeRecoveryProfileHashes.

    std::vector<unsigned char> magic_pre;
    AppendU256(magic_pre, base.network_id);
    AppendU256(magic_pre, base.activation_id);
    AppendU256(magic_pre, rec.recovery_profile_id);
    const uint256 magic_full = RecoveryTaggedHash("QSAVE/recovery/magic/v1", magic_pre);
    rec.recovery_magic.assign(magic_full.begin(), magic_full.begin() + 16);

    rec.scope_mode = RecoveryScopeMode::UNIVERSAL_UNMIGRATED;
    rec.rapid_recovery_delay_blocks = delay_blocks;
    rec.maximum_recovery_absolute_fee = 100000;
    rec.maximum_recovery_fee_rate = 2000;
    rec.entry_record_cost = 500;
    rec.release_proof_cost_per_item = 2000;
    rec.governance_release_cost = 4000;
    rec.max_release_items_per_tx = 32;

    rec.control = control != nullptr ? *control : RegtestDefaultPoolControl();
    // The real verifier, through the registry dispatch (pool.h).
    rec.pq_quorum_verifier_id = SlhDsaPoolAuthVerifierId();

    // Two establishment routes: 1 = pre-committed
    // authority, 2 = release-proved. The entry-attested route is removed.
    // Both are pinned here to the verifier that refuses every release
    // (registered/lane.h). LoadQSAVEProfile puts route 1 on the registered
    // route's release verifier when the profile has the registered lane, and
    // route 2 on the seed-proof release verifier when it has the seed lanes.
    for (uint8_t r = 1; r <= 2; ++r) {
        QSAVERecoveryRouteConfig cfg;
        cfg.route_number = r;
        cfg.route_rule_id = RecoveryTaggedHash("QSAVE/recovery/route-rule/v2", {r});
        cfg.verifier_id = registered::LaneReleaseGuardVerifierId();
        cfg.enabled = true;
        rec.routes.push_back(cfg);
    }

    rec.policy_table = {
        {/*class*/ 0, /*prov*/ 0, /*reserve*/ 10000, /*challenge*/ 144, /*reserve blocks*/ 288},
        {1, 2500, 7500, 72, 144},
        {2, 7500, 2500, 36, 72},
        {3, 9000, 1000, 18, 36},
    };

    // Native registry: EMPTY (P2MR deferred; an empty registry
    // is valid).

    FinalizeRecoveryProfileHashes(rec, base);
    return rec;
}

} // namespace

std::vector<unsigned char> QSAVERecoveryProfile::CanonicalEncode(const uint256& network_id,
                                                                 const uint256& activation_id) const
{
    // Field-for-field mirror of the `enc` construction in gen_profile_pins.py.
    std::vector<unsigned char> enc;
    AppendU256(enc, network_id);
    AppendU256(enc, activation_id);
    AppendU256(enc, recovery_profile_id);
    AppendU256(enc, recovery_policy_id);
    // conditional_profile_hash (the deployment-profile hash) is NOT encoded:
    // the deployment profile commits to this profile's hash.
    AppendU256(enc, automatic_factor_registry_hash);
    AppendU256(enc, mandatory_factor_policy_hash);
    AppendU256(enc, post_quantum_native_registry_hash);
    AppendBytes(enc, recovery_magic.data(), recovery_magic.size());
    AppendU8(enc, static_cast<uint8_t>(scope_mode));
    AppendU32(enc, rapid_recovery_delay_blocks);
    AppendI64(enc, maximum_recovery_absolute_fee);
    AppendI64(enc, maximum_recovery_fee_rate);
    AppendI64(enc, entry_record_cost);
    AppendI64(enc, release_proof_cost_per_item);
    AppendI64(enc, governance_release_cost);
    AppendU32(enc, max_release_items_per_tx);
    // The whole control structure, by its hash (pool.h PoolControl::Encode).
    AppendU256(enc, PoolControlHash(control));
    AppendU8(enc, static_cast<uint8_t>(routes.size()));
    for (const QSAVERecoveryRouteConfig& r : routes) {
        AppendU8(enc, r.route_number);
        AppendU256(enc, r.route_rule_id);
        AppendU256(enc, r.verifier_id);
        AppendU8(enc, r.enabled ? 1 : 0);
    }
    AppendU8(enc, static_cast<uint8_t>(policy_table.size()));
    for (const QSAVERecoveryPolicyRow& row : policy_table) {
        AppendU8(enc, row.evidence_class);
        AppendU16(enc, row.provisional_release_bps);
        AppendU16(enc, row.reserve_bps);
        AppendU32(enc, row.challenge_blocks);
        AppendU32(enc, row.reserve_blocks);
    }
    AppendU256(enc, pq_quorum_verifier_id);
    // The native registry is committed through post_quantum_native_registry_hash.
    return enc;
}

uint256 ComputeRecoveryProfileHash(const QSAVERecoveryProfile& rec,
                                   const uint256& network_id,
                                   const uint256& activation_id)
{
    return RecoveryTaggedHash("QSAVE/recovery/profile-hash/v3",
                              rec.CanonicalEncode(network_id, activation_id));
}

void FinalizeRecoveryProfileHashes(QSAVERecoveryProfile& rec, const QSAVEProductionProfile& base)
{
    rec.automatic_factor_registry_hash = ComputeAutomaticFactorRegistryHash(base);
    rec.mandatory_factor_policy_hash = ComputeMandatoryFactorPolicyHash(base);
    rec.post_quantum_native_registry_hash = ComputeNativeRegistryHash(rec.native_registry);
    rec.recovery_profile_hash = ComputeRecoveryProfileHash(rec, base.network_id, base.activation_id);
    rec.conditional_profile_hash = ComputeDeploymentProfileHash(BuildDeploymentProfile(base, rec));
}

std::optional<QSAVERecoveryProfile> BuildRegtestRecoveryProfile(const QSAVEProductionProfile& base)
{
    return BuildImpl(base, /*delay_blocks=*/0);
}

std::optional<QSAVEProductionProfile> BuildRegtestBaseProfileForTest(
    int optional_height, int mandatory_height, bool pair_carrier, PairPlacement placement)
{
    // As LoadQSAVEProfile builds regtest-recovery-v01: the base profile
    // under that name, then the registered lane of the registry in force.
    QSAVEProductionProfile profile = BuildRegtestBaseProfile(
        "regtest-recovery-v01", /*network_id_seed=*/"network",
        optional_height, mandatory_height,
        RegtestBaseConsensusLimits(), RegtestBasePolicyLimits());
    profile.qsave_optional_spend_height = optional_height;
    profile.qsave_mandatory_height = mandatory_height;
    if (const std::shared_ptr<const registered::Registry> registry = registered::ActiveRegistry(ChainType::REGTEST)) {
        registered::ApplyLane(profile, *registry);
    }
    if (pair_carrier) ApplyPairCarrier(profile, placement);
    if (!ValidateAndFinalizeProfile(profile, ChainType::REGTEST)) return std::nullopt;
    return profile;
}

std::optional<QSAVERecoveryProfile> BuildRegtestRecoveryDelayVariantForTest(const QSAVEProductionProfile& base)
{
    return BuildImpl(base, /*delay_blocks=*/3);
}

std::optional<QSAVERecoveryProfile> BuildRegtestRecoveryProfileWithControl(const QSAVEProductionProfile& base,
                                                                           const PoolControl& control)
{
    return BuildImpl(base, /*delay_blocks=*/0, &control);
}

PoolControl RegtestDefaultPoolControl()
{
    PoolControl c;
    // The Profile S entry the holders sign under. SLH-DSA-SHA2-128s is a TEST
    // CHOICE (the parameter set is not decided); so is the profile byte.
    registered::RegistryEntry& e = c.pq_entry;
    e.entry_version = registered::ENTRY_VERSION;
    e.authority_profile = 0x03;
    e.kind = registered::FactorKind::SIGNATURE_AUTHORITY;
    e.parameter_set = 20; // SLH-DSA-SHA2-128s (last arc of the NIST OID)
    e.verifier = registered::VerifierId::SLH_DSA_PURE;
    e.message_layout = registered::MessageLayout::QD4_AUTHORIZATION;
    e.status = registered::EntryStatus::MANDATORY;
    e.record_formats = registered::FORMAT_BIT_SINGLE;
    e.source_profiles = {0x01};
    const std::string id{"QSAVE-POOL-SLHDSA-v1"};
    e.factor_id.assign(id.begin(), id.end());
    e.factor_version = 1;
    e.public_key_bytes = 32;
    e.signature_bytes = 7856;
    e.verify_cost = registered::WorstCaseVerifyCompressions(e.parameter_set, 32, 0);
    // The draft's structure: two groups of five, three from each, both
    // required. One level, no delay, no veto holder.
    c.groups.resize(2);
    BuildPinnedGroup(kRecoveryPoolKeys, kRecoveryPoolPqKeyHashes, 3, c.groups[0]);
    BuildPinnedGroup(kSupervisorPoolKeys, kSupervisorPoolPqKeyHashes, 3, c.groups[1]);
    c.levels.push_back(PoolLevel{{0, 1}, 0});
    return c;
}

bool ValidateRecoveryProfile(const QSAVERecoveryProfile& rec,
                             const QSAVEProductionProfile& base,
                             std::string& error)
{
    const auto fail = [&error](const std::string& why) {
        error = "QSAVE recovery profile: " + why;
        return false;
    };
    if (rec.recovery_profile_id.IsNull() || rec.recovery_policy_id.IsNull()) {
        return fail("null identity");
    }
    // Content hashes: each stored value must equal the hash of the content it
    // names. A stored hash that names anything else is a substituted value.
    if (rec.automatic_factor_registry_hash != ComputeAutomaticFactorRegistryHash(base)) {
        return fail("automatic_factor_registry_hash does not match the registry content");
    }
    if (rec.mandatory_factor_policy_hash != ComputeMandatoryFactorPolicyHash(base)) {
        return fail("mandatory_factor_policy_hash does not match the policy content");
    }
    if (rec.post_quantum_native_registry_hash != ComputeNativeRegistryHash(rec.native_registry)) {
        return fail("post_quantum_native_registry_hash does not match the registry content");
    }
    if (rec.scope_mode != RecoveryScopeMode::UNIVERSAL_UNMIGRATED) return fail("unknown scope_mode");
    if (rec.recovery_magic.size() != 16) return fail("recovery_magic must be 16 bytes");
    if (base.spend_magic.size() >= 16 &&
        std::equal(rec.recovery_magic.begin(), rec.recovery_magic.end(), base.spend_magic.begin())) {
        return fail("recovery_magic collides with spend_magic");
    }
    if (rec.maximum_recovery_absolute_fee <= 0 || rec.maximum_recovery_fee_rate <= 0) {
        return fail("fee caps must be positive");
    }
    if (rec.entry_record_cost <= 0 || rec.release_proof_cost_per_item <= 0 ||
        rec.governance_release_cost <= 0 || rec.max_release_items_per_tx == 0) {
        return fail("cost rows must be positive");
    }
    {
        // The control structure: every rule of pool.h ValidatePoolControl.
        std::string control_error;
        if (!ValidatePoolControl(rec.control, control_error)) return fail(control_error);
    }
    if (rec.pq_quorum_verifier_id.IsNull()) return fail("null pool verifier id");
    if (rec.routes.size() != 2) return fail("exactly two establishment routes must be pinned");
    for (size_t i = 0; i < rec.routes.size(); ++i) {
        const QSAVERecoveryRouteConfig& r = rec.routes[i];
        if (r.route_number != i + 1) return fail("route ordinals must be 1,2 ascending");
        if (r.route_rule_id.IsNull() || r.verifier_id.IsNull()) return fail("null route id");
        for (size_t j = 0; j < i; ++j) {
            if (rec.routes[j].route_rule_id == r.route_rule_id) return fail("duplicate route_rule_id");
        }
    }
    // An EMPTY native registry is valid.
    if (rec.native_registry.size() > 64) return fail("PQ-native registry exceeds 64 entries");
    for (size_t i = 0; i < rec.native_registry.size(); ++i) {
        const QSAVENativePathEntry& e = rec.native_registry[i];
        if (e.native_path_id.IsNull() || e.native_path_version == 0 ||
            e.output_and_executed_path_rule_hash.IsNull() || e.authorization_statement_hash.IsNull() ||
            e.verifier_id.IsNull() || e.verifier_program_hash.IsNull() ||
            e.transaction_message_id.IsNull() || e.canonical_encoding_id.IsNull() ||
            e.cost_table_id.IsNull() || e.test_vector_suite_id.IsNull()) {
            return fail("PQ-native registry entry has a null field");
        }
        if (e.activation_id != base.activation_id) {
            return fail("PQ-native registry entry is pinned to another activation");
        }
        for (size_t j = 0; j < i; ++j) {
            if (rec.native_registry[j].native_path_id == e.native_path_id) {
                return fail("duplicate native_path_id");
            }
        }
    }
    if (rec.policy_table.empty() || rec.policy_table.size() > 16) return fail("policy table size out of range");
    for (const QSAVERecoveryPolicyRow& row : rec.policy_table) {
        if (row.provisional_release_bps > 10000 || row.reserve_bps > 10000 ||
            row.provisional_release_bps + row.reserve_bps > 10000) {
            return fail("policy basis points exceed 10000");
        }
        if (row.challenge_blocks == 0) return fail("zero challenge period");
        if (row.reserve_blocks == 0) return fail("zero reserve period");
    }
    const uint256 recomputed = ComputeRecoveryProfileHash(rec, base.network_id, base.activation_id);
    if (recomputed != rec.recovery_profile_hash) return fail("recovery_profile_hash mismatch");
    // The deployment profile commits to everything above plus the heights,
    // carrier format, cost table and vector suite of the base profile.
    if (ComputeDeploymentProfileHash(BuildDeploymentProfile(base, rec)) != rec.conditional_profile_hash) {
        return fail("conditional_profile_hash does not match the deployment profile");
    }
    return true;
}

} // namespace recovery

} // namespace QSAVE
