// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: chain-specific production profile (the QSAVE protocol specification, "Production Profile Shape").
// The profile is a consensus input, not a wallet preference. No production
// implementation may infer missing values, use local defaults, or accept
// unknown values for compatibility (the QSAVE protocol specification, "Production Profile"). The loader and
// startup self-check are fail-closed: any missing/unresolvable value disables
// mandatory QSAVE rather than guessing.

#ifndef BITCOIN_CONSENSUS_QSAVE_PROFILE_H
#define BITCOIN_CONSENSUS_QSAVE_PROFILE_H

#include <consensus/qsave/bundle.h> // AggregationMode
#include <consensus/qsave/pair.h> // PROVISIONAL: CarrierKind, QSAVEPairCarrierProfile
#include <consensus/qsave/recovery/profile.h> // QSAVE protective recovery
#include <uint256.h>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

class CChainParams;
namespace Consensus {
struct Params;
} // namespace Consensus

namespace QSAVE {

// =====================================================================
// Consensus limits (the QSAVE protocol specification, "Consensus Constants" / "Cost Table")
// =====================================================================
// All counts/sizes/costs are abstract-unit ceilings enforced by the consensus
// path. The cost-table fixed/per-claim entries are indexed by the proof-system
// profile (see ProofSystemProfile) and consumed by cost.h.

struct QSAVEConsensusLimits {
    uint32_t max_bundle_bytes{0};            //!< CONSENSUS_MAX_QSAVE_BUNDLE_BYTES
    uint32_t max_inputs_per_tx{0};           //!< CONSENSUS_MAX_QSAVE_INPUTS_PER_TX
    uint32_t max_proofs_per_tx{0};           //!< CONSENSUS_MAX_QSAVE_PROOFS_PER_TX
    uint32_t max_chunk_payload_bytes{0};     //!< CONSENSUS_MAX_QSAVE_CHUNK_PAYLOAD_BYTES
    uint32_t max_spend_chunks_per_tx{0};     //!< CONSENSUS_MAX_QSAVE_SPEND_CHUNKS_PER_TX
    int64_t max_verify_cost_per_tx{0};       //!< CONSENSUS_MAX_QSAVE_VERIFY_COST_PER_TX
    int64_t max_verify_cost_per_block{0};    //!< CONSENSUS_MAX_QSAVE_VERIFY_COST_PER_BLOCK
};

// =====================================================================
// Policy limits (the QSAVE protocol specification, "Consensus Constants" / "Carrier Standardness Profile")
// =====================================================================
// Relay/mempool ceilings. Each MUST be <= the corresponding consensus limit
// (asserted at profile load).

struct QSAVEPolicyLimits {
    uint32_t max_bundle_bytes{0};            //!< POLICY_MAX_QSAVE_BUNDLE_BYTES
    uint32_t max_inputs_per_tx{0};           //!< POLICY_MAX_QSAVE_INPUTS_PER_TX
    uint32_t max_carrier_outputs{0};         //!< POLICY_MAX_QSAVE_CARRIER_OUTPUTS
    uint32_t max_proofs_per_tx{0};           //!< POLICY_MAX_QSAVE_PROOFS_PER_TX
    uint32_t max_chunk_payload_bytes{0};     //!< POLICY_MAX_QSAVE_CHUNK_PAYLOAD_BYTES
    uint32_t max_spend_chunks_per_tx{0};     //!< POLICY_MAX_QSAVE_SPEND_CHUNKS_PER_TX
    int64_t max_verify_cost_per_tx{0};       //!< POLICY_MAX_QSAVE_VERIFY_COST_PER_TX
    int64_t max_verify_cost_per_package{0};  //!< POLICY_MAX_QSAVE_VERIFY_COST_PER_PACKAGE
    //!< POLICY_MIN_QSAVE_AGGREGATION_MODE. Validated for a known value at profile
    //!< load (profile.cpp). RESERVED: not yet enforced as a relay gate
    //!< — relay currently accepts every known aggregation mode; wiring a
    //!< "bundle.aggregation_mode must be >= this" check into PolicyQSAVECarrierChecks
    //!< is a future relay-policy tightening, not a consensus rule.
    AggregationMode min_aggregation_mode{AggregationMode::PER_AUTH_GROUP};
};

// =====================================================================
// Cost-table entry (the QSAVE protocol specification, "Cost Table")
// =====================================================================
// One row of the per-(proof_system_id, verifier_id, proof_shape_id,
// aggregation_mode) cost table. The piecewise surcharge is a deterministic
// table keyed by inclusive claim_count ranges; no extrapolation is permitted
// and the top range must equal CONSENSUS_MAX_QSAVE_INPUTS_PER_TX.

struct QSAVECostTableEntry {
    uint256 verifier_id;
    uint256 proof_shape_id;
    AggregationMode aggregation_mode{AggregationMode::PER_TRANSACTION};
    int64_t fixed_cost{0};
    int64_t per_claim_cost{0};

    //! Inclusive [first, last] claim_count range and its surcharge. Ranges are
    //! contiguous, non-overlapping, and the union must equal
    //! [1, CONSENSUS_MAX_QSAVE_INPUTS_PER_TX]. claim_count outside the table is
    //! invalid (no extrapolation).
    struct SurchargeRange {
        uint32_t first_claim_count{0};
        uint32_t last_claim_count{0};
        int64_t surcharge{0};
    };
    std::vector<SurchargeRange> piecewise_surcharge;
};

// =====================================================================
// Proof system profile (the QSAVE protocol specification, "Proof System Profile")
// =====================================================================

struct ProofSystemProfile {
    uint16_t proof_system_id{0};
    uint256 verifier_id;
    uint256 verifier_program_hash;
    uint256 proof_shape_id;
    std::vector<unsigned char> transcript_domain;
    std::vector<AggregationMode> aggregation_modes;
    bool production_aggregation_required{false};
    uint256 proof_public_input_layout_hash;

    //! QSAVE: the auth modes THIS proof
    //! system's verifier proves sound. The profile-level direct_auth_modes is
    //! the union across proof systems; the load/startup capability cross-check
    //! validates each verifier against ITS OWN set here, not the union (a
    //! global cross-check would make two verifiers that prove different
    //! modes mutually unloadable).
    //! MUST be non-empty; validated at profile load. A claim whose auth_mode
    //! is outside its bundle's proof system is rejected by that verifier's own
    //! auth-mode gate (fail closed); transactions mixing auth modes across
    //! proof systems are therefore unspendable in one bundle and must be split
    //! by the wallet (the mixed-mode rule).
    std::vector<AuthMode> direct_auth_modes;

    //! Deterministic serialized aggregate-proof byte length, a pure function of
    //! (verifier_id, proof_shape_id, aggregation_mode, claim_count) under this
    //! profile (the QSAVE protocol specification Transport Header "expected_proof_length"). No randomized or
    //! prover-choice-dependent length is permitted.
    uint64_t (*expected_proof_length)(const uint256& verifier_id,
                                      const uint256& proof_shape_id,
                                      AggregationMode aggregation_mode,
                                      uint32_t claim_count) {nullptr};
};

// =====================================================================
// Benchmark / signer resource profiles (the QSAVE protocol specification, "Proving Benchmark Profile",
// "Signer Resource Profile", "Benchmark Profile")
// =====================================================================

//! Validation-time benchmark envelope (the QSAVE protocol specification, "benchmark_profile"). Cost-table
//! entries must be derived from these benchmarked measurements, not guessed.
struct QSAVEBenchmarkProfile {
    std::string reference_validation_hardware;
    uint64_t max_block_validation_time_ms{0};
    uint64_t max_tx_validation_time_ms{0};
    uint64_t max_validation_memory_peak_bytes{0};
};

struct QSAVEProvingBenchmarkProfile {
    std::string reference_wallet_cpu;
    uint64_t reference_wallet_memory_bytes{0};
    uint32_t max_single_input_proving_seconds{0};
    uint32_t max_typical_multi_input_proving_seconds{0};
    uint32_t max_policy_input_proving_seconds{0};
    uint64_t max_prover_memory_bytes{0};
    uint64_t max_prover_temp_storage_bytes{0};
};

struct QSAVESignerResourceProfile {
    uint64_t max_ram_bytes{0};
    uint64_t max_transient_storage_bytes{0};
    uint32_t max_authorization_proof_seconds_per_input{0};
    uint32_t max_authorization_proof_bytes_per_input{0};
    uint32_t max_signer_to_coordinator_transmission_seconds{0};
    std::vector<uint256> supported_signer_authorization_proof_systems;
};

// =====================================================================
// Soft-confiscation caps (the QSAVE protocol specification, "Production Profile Shape")
// =====================================================================

struct QSAVEDormantUnsupportedCap {
    uint64_t absolute_btc_cap_satoshis{0};
    uint16_t fraction_of_total_supply_bps{0};
    uint8_t measurement_horizon_years{0};
};

struct QSAVESuccessorAtRiskCap {
    uint64_t absolute_btc_cap_satoshis{0};
    uint16_t fraction_of_total_supply_bps{0};
    uint8_t measurement_extension_months{0};
};

// =====================================================================
// Derivation scheme / public-input layout descriptors (profile inputs)
// =====================================================================

struct DerivationSchemeProfile {
    uint256 derivation_scheme_id;
    std::vector<AuthMode> applicable_auth_modes;
};

struct QSAVEPublicInputLayout {
    uint256 layout_id;
    AuthMode auth_mode{AuthMode::HD_WALLET_ROOT};
};

// =====================================================================
// Production profile (the QSAVE protocol specification, "Production Profile Shape")
// =====================================================================

struct QSAVEProductionProfile {
    uint16_t profile_version{0};
    uint256 network_id;
    uint256 activation_id;
    int32_t qsave_optional_spend_height{0};
    int32_t qsave_mandatory_height{0};
    //! Deployment-profile field `watermark_cutoff_height`. No watermark factor
    //! exists in this tree, so every profile here pins 0 ("no watermark factor
    //! in the registry") and load refuses any other value. Placeholder
    //! semantics: the BIP leaves the encoding and value TBD.
    int32_t watermark_cutoff_height{0};
    std::vector<ProofSystemProfile> proof_systems;
    std::vector<AuthMode> direct_auth_modes;
    std::vector<DerivationSchemeProfile> derivation_schemes;
    uint256 canonical_encoding_id; //!< == SHA256("QSAVE/v1/canonical-encoding")
    uint256 carrier_format_id;
    //! Hash of the cost table CONTENT (deployment.h ComputeCostTableId), not
    //! of a name. Load refuses a value that does not match the table.
    uint256 cost_table_id;
    QSAVEConsensusLimits consensus_limits;
    QSAVEPolicyLimits policy_limits;
    std::vector<QSAVECostTableEntry> cost_table;
    QSAVEBenchmarkProfile benchmark_profile;
    QSAVEProvingBenchmarkProfile proving_benchmark_profile;
    QSAVESignerResourceProfile signer_resource_profile;
    QSAVEDormantUnsupportedCap dormant_unsupported_cap;
    QSAVESuccessorAtRiskCap successor_at_risk_cap;
    std::vector<QSAVEPublicInputLayout> public_input_layouts;
    uint256 test_vector_suite_id;

    //! PROVISIONAL (the carrier may change): how the factor bundle travels. The
    //! default is the OP_RETURN carrier. PAIRED_PROOF_TX is witness-carrier
    //! design 2 (pair.h); `pair` holds its values and is set exactly when the
    //! kind is PAIRED_PROOF_TX.
    CarrierKind carrier_kind{CarrierKind::OUTPUT_OP_RETURN};
    std::optional<QSAVEPairCarrierProfile> pair;

    //! Set by registered::ApplyLane: the registry in force admits
    //! multisignature signer records (multisig_factor.h RegistryAdmitsMultisig),
    //! so the registered lane takes an m-of-n
    //! script of a P2WSH or
    //! legacy P2SH output. Not part of any hash: the registry hash, which the
    //! lane's ids commit to, already fixes it. Read by DeclaredFactorPath.
    bool registered_lane_takes_multisig{false};

    //! The optional-stage switch. PROVISIONAL.
    //! Read by ConnectBlock (which rules a block is held to in the optional
    //! window) and by mempool acceptance (how a failure there is classed).
    //! It is a field of the deployment profile and is committed by its hash
    //! (deployment.h), so two nodes that differ in it have different profile
    //! hashes and recovery records made for one are not valid for the other.
    OptionalStageMode optional_stage_mode{OptionalStageMode::CONSENSUS_FROM_OPTIONAL};

    //! QSAVE_SPEND_MAGIC for this profile (leading 16 bytes of the spend-magic
    //! tagged hash). Cached so the carrier scanner does not recompute per output.
    std::vector<unsigned char> spend_magic;

    //! QSAVE protective recovery extension. Recovery is
    //! part of the base rule: LoadQSAVEProfile attaches it to every profile it returns.
    //! std::nullopt occurs only in a hand-built profile; with a finite
    //! enforcement height startup refuses it and consensus rejects every
    //! transaction in the mandatory window (qsave-recovery-profile-missing).
    std::optional<recovery::QSAVERecoveryProfile> recovery;

    //! True iff this profile carries a complete, internally consistent set of
    //! consensus values (set by LoadQSAVEProfile after validation). When false,
    //! mandatory QSAVE must not be enabled (fail closed).
    bool loaded{false};

    //! Look up a proof-system profile by id. Returns nullptr if unknown
    //! (caller maps to qsave-unknown-profile-value).
    const ProofSystemProfile* FindProofSystem(uint16_t proof_system_id) const;
};

// =====================================================================
// Loader / startup self-check
// =====================================================================

//! Load and validate the QSAVE production profile for the given chain. Returns
//! std::nullopt when no profile is defined for the chain (e.g. production
//! chains before the activation proposal pins values), or when validation fails
//! (fail closed). On success the returned profile has `loaded == true`,
//! `spend_magic` populated, and policy_limits <= consensus_limits verified.
//! The SLH-DSA parameter set of the
//! shipping profiles' registries and pool, SLH-DSA-SHA2-128s (the last arc of
//! its NIST OID, as the registry encodes it).
inline constexpr uint8_t SHIPPING_SLHDSA_PARAMETER_SET{20};

//! The profile names LoadQSAVEProfile knows:
//!   - regtest-qsave-default-v01 (regtest, the default; below);
//!   - regtest-qsave-lanes-v01 (regtest; needs a registry in force);
//!   - regtest-recovery-v01 (regtest; the test profile on the OP_RETURN
//!     carrier, or the pair, that keeps the test switches; it has a proof
//!     system only with a registry in force or under -qsaveseedlane, and
//!     does not load otherwise);
//!   - the development network's (a custom signet; kernel/chainparams.h).
//! Every profile is built from one base that has no proof system; the lanes
//! (the registered route, the seed proof) are the only proof systems. The
//! STK1 profiles (regtest-stk1-v06, regtest-stk1-v07) are removed: those
//! names load nothing. regtest-seedproof-v01 (the STK2 scaffold verifier) is
//! refused by the arg parser on every chain and loads nothing either: the
//! scaffold verifier is a test double (src/test/util/qsave_seedproof_scaffold.h).

//! The profile a regtest node loads when -qsaveprofile is not given.
//! Composed as regtest-qsave-lanes-v01 is: the seed
//! lanes always, the registered lane when a registry is in force, the paired
//! carrier, consensus from the optional height, the confirmed veto only, SLH-DSA-SHA2-128s
//! registries only. It loads with no registry; recovery route 1 then stays
//! on the verifier that refuses every release.
inline constexpr const char* REGTEST_DEFAULT_PROFILE_NAME{"regtest-qsave-default-v01"};

std::optional<QSAVEProductionProfile> LoadQSAVEProfile(const CChainParams& params);

namespace recovery {
struct PoolControl; // recovery/pool.h
//! Test hook (unit tests, fuzz): the loader's composition of the regtest test
//! profile (regtest-recovery-v01's identifiers and limits) with no read of
//! process-wide argument state and WITHOUT the recovery extension. Its proof
//! system is the registered lane of the registry in force on regtest; with no
//! registry in force a profile has no proof system and nullopt is returned.
//! The carrier is OP_RETURN, or the paired proof transaction. The caller
//! attaches the recovery extension (src/test/util/qsave_recovery_doubles.h).
std::optional<QSAVEProductionProfile> BuildRegtestBaseProfileForTest(
    int optional_height, int mandatory_height, bool pair_carrier = false,
    PairPlacement placement = PairPlacement::IMMEDIATELY_AFTER);
} // namespace recovery

//! PROVISIONAL (the carrier may change): the witness version of the reserved
//! carrier program in the regtest profiles. Not 2 (BIP 360 draft) and not 3
//! (that draft's earlier choice).
inline constexpr uint8_t REGTEST_PAIR_CARRIER_WITNESS_VERSION = 14;

//! PROVISIONAL (the carrier may change): switch an assembled, not yet finalized
//! profile to the paired proof transaction. Changes carrier_format_id (so the
//! spend magic and the profile hash), sets one chunk per region (the chunk
//! ceiling becomes the bundle ceiling), and fills `pair` except its scripts,
//! which the finalizer derives.
void ApplyPairCarrier(QSAVEProductionProfile& profile, PairPlacement placement);

//! Integration: the seed-derivation factor as lanes of the profile (always in
//! the regtest default, the lanes profile and the development network's;
//! by -qsaveseedlane in regtest-recovery-v01). One proof system per source
//! family, because the unified
//! seed-proof verifier has one proof shape per family and a proof system pins
//! one shape. All four pin the same verifier id
//! (QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofVerifierId).
inline constexpr uint16_t SEED_LANE_PROOF_SYSTEM_ID_P2WPKH{9};
inline constexpr uint16_t SEED_LANE_PROOF_SYSTEM_ID_P2PKH{10};
inline constexpr uint16_t SEED_LANE_PROOF_SYSTEM_ID_P2SH_P2WPKH{11};
//! Taproot key path (source family 0x03, BIP86, no script tree):
//! a trace of its own at 2^17 rows, 30 queries.
inline constexpr uint16_t SEED_LANE_PROOF_SYSTEM_ID_P2TR{12};
//! The bundle ceiling a profile with the seed lane has, consensus and policy:
//! 400,000 bytes (the proof as witness
//! data, 1 weight unit per byte). The largest possible proof with its wire
//! prefix is 317,352 bytes for the three 2^16 shapes and 326,568 bytes for
//! the Taproot shape (unified_seed_stark.h).
inline constexpr uint32_t SEED_LANE_MAX_BUNDLE_BYTES{400'000};
//! The verification cost of one seed proof, in the cost table's units.
//! MEASURED. One unit is one SHA-2 compression of an SLH-DSA
//! verification, which is what the registered lane's rows are counted in
//! (registry entry verify_cost). On the measurement machine, loaded
//! (8 December 2026): SLH-DSA-SHA2-128s verified at 28,570 compressions per
//! millisecond, and one seed proof verified in 1.64 to 1.97 seconds on one
//! thread, which is 47 to 56 million units. A rejected proof costs the same
//! or less.
inline constexpr int64_t SEED_LANE_PROOF_COST{50'000'000};
//! The cost row of each seed-proof shape. Per shape, not one number for all
//! seed proofs: the three shapes here are all 2^16 traces and were measured
//! together, so they carry the same value.
inline constexpr int64_t SEED_LANE_PROOF_COST_P2WPKH{SEED_LANE_PROOF_COST};
inline constexpr int64_t SEED_LANE_PROOF_COST_P2PKH{SEED_LANE_PROOF_COST};
inline constexpr int64_t SEED_LANE_PROOF_COST_P2SH_P2WPKH{SEED_LANE_PROOF_COST};
//! The Taproot shape's own row (2^17 rows):
//! twice the other shapes, so a block holds four; the figure is to be
//! confirmed by a measurement on a quiet machine. Measured:
//! on the measurement machine at a
//! load average of 170 to 230 on 18 cores (9 December 2026), one proof of
//! each shape verified in turn on one thread, 18 runs each: P2WPKH 3.2 to
//! 11.1 seconds (mean 6.35), Taproot 7.5 to 20.6 seconds (mean 12.73). The
//! ratio of the means is 2.00, of the medians 1.94, of the minima 2.36. The
//! row is twice the 2^16 row. Under the per-block ceiling below a block then
//! holds 4 Taproot proofs where it holds 8 of the other shapes.
inline constexpr int64_t SEED_LANE_PROOF_COST_P2TR{100'000'000};
//! The per-block verification cost ceiling of a profile with the seed lane.
//! A PROFILE VALUE. 400 million units is 8 seed proofs of the 2^16
//! shapes, or 4 Taproot proofs: about 14 seconds of verification on one
//! thread of that machine, about 2 on eight. (The block weight limit alone
//! admits 14 proofs of either kind.)
inline constexpr int64_t SEED_LANE_MAX_BLOCK_COST{400'000'000};
//! Add the four proof systems (P2WPKH, P2PKH, P2SH-P2WPKH, P2TR key path),
//! the HD_WALLET_ROOT layout if the profile has none, one cost row each, and
//! raise the bundle ceilings. Call before
//! ApplyPairCarrier (which sets the chunk ceiling from the bundle ceiling)
//! and before ValidateAndFinalizeProfile. One claim per bundle: a proof is
//! for one input, and one proof fills most of a bundle.
void ApplySeedProofLane(QSAVEProductionProfile& profile);

//! Universal coverage.
//!
//! DeclaredFactorPath: what the verifiers of the profile's proof systems take
//! of a script class. It is answered from the verifiers, family by family,
//! and not from the Script Type Authorization Table: that table says which
//! auth mode a claim may name for a class (it permits HD_WALLET_ROOT for
//! P2PK), and a claim it permits is still refused when no verifier takes the
//! script. The registered lane takes the single-key source families its
//! spend verifier takes (spend_verifier.h MAX_SINGLE_KEY_SOURCE_FAMILY) and,
//! under a registry that admits them, multisignature scripts of two classes
//! (lane.h IsLaneMultisigType). A seed lane takes the one family whose shape
//! it pins (QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeFor). A proof
//! system of any other verifier takes nothing this function knows of.
//! So P2PK, the bare classes, the unknown classes and P2SH-P2WSH have no
//! factor path under any profile here, and P2WSH and legacy P2SH have one for
//! a multisignature script only, and only under such a registry.
//! HasDeclaredFactorPath: DeclaredFactorPath is not NONE (some script of the
//! class has a factor).
//! ScriptTypesWithoutFactorPath: the universal-scope classes for which it is
//! NONE, enum-ascending. A spend of such a class cannot carry a factor and
//! takes the recovery path; the wallet and getqsaveinfo report this set.
//! ScriptTypesWithMultisigFactorOnly: the classes for which it is
//! MULTISIG_ONLY. Any other script of such a class is recovery only.
enum class FactorPathKind : uint8_t {
    NONE,          //!< recovery only
    MULTISIG_ONLY, //!< an m-of-n multisignature script of the class has a factor; any other script of it is recovery only
    SINGLE_KEY,    //!< every output of the class has a factor path (Taproot: its key path)
};
FactorPathKind DeclaredFactorPath(const QSAVEProductionProfile& profile, PrevoutScriptType type);
std::vector<PrevoutScriptType> ScriptTypesWithMultisigFactorOnly(const QSAVEProductionProfile& profile);
//! HasRecoveryPath: the profile's recovery extension admits `type`.
//! CheckFactorOrRecoveryCoverage: the startup guard. With a finite enforcement
//! height, every universal-scope class must have a factor path or a recovery
//! path, and a profile with no recovery extension is refused outright. Returns
//! false and sets `error` otherwise. Every class keeps a valid spend form.
bool HasDeclaredFactorPath(const QSAVEProductionProfile& profile, PrevoutScriptType type);
std::vector<PrevoutScriptType> ScriptTypesWithoutFactorPath(const QSAVEProductionProfile& profile);
bool HasRecoveryPath(const QSAVEProductionProfile& profile, PrevoutScriptType type);
bool CheckFactorOrRecoveryCoverage(const QSAVEProductionProfile& profile, std::string& error);

//! Startup check of the activation parameters.
//! Returns false and sets `error` if, in mode SIGNALLED, the parameters cannot
//! give the common switch-on the mode exists for: a real signalling start, no
//! clock timeout, a threshold of more than half the period, an optional height
//! that is a period boundary at or above three periods, and a version-bits
//! minimum activation height equal to it. Mode FLAG_HEIGHT has nothing to
//! check. Called by StartupCheckQSAVEProfile for every loaded profile.
bool CheckQSAVEActivationParams(const Consensus::Params& consensus, std::string& error);

//! Fail-closed startup self-check. Returns false (and sets
//! `error`) if a production chain sets qsave_mandatory_height without a
//! registered production verifier for the profile's verifier_id, or if the
//! height ordering (mandatory >= optional >= earliest DEPLOYMENT_QSAVE ACTIVE)
//! is violated, or if policy_limits exceed consensus_limits. A node that fails
//! this check must refuse to start rather than enable mandatory QSAVE.
bool StartupCheckQSAVEProfile(const CChainParams& params,
                             const std::optional<QSAVEProductionProfile>& profile,
                             std::string& error);

} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_PROFILE_H
