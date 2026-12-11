// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the deployment profile of the conditional-spending proposal, its
// canonical encoding and hash, the content hashes of the artifacts it commits
// to, and the post-quantum-native path registry (the conditional-spending
// draft, "Deployment profile" and "Post-quantum-native registry").
//
// Every identifier here is a hash of CONTENT under a domain tag:
//
//   cost table id            TaggedHash("QSAVE/cost-table/v1", EncodeCostTable)
//   automatic factor registry TaggedHash("QSAVE/registry/automatic-factor/v1", ...)
//   mandatory factor policy  TaggedHash("QSAVE/policy/mandatory-factor/v1", ...)
//   native registry          TaggedHash("QSAVE/registry/pq-native/v1", ...)
//   deployment profile       TaggedHash("QSAVE/deployment-profile/v1", ...)
//
// TaggedHash(tag, msg) = SHA256(SHA256(tag) || SHA256(tag) || msg). Integers
// are little-endian fixed width; a list is a u32 count followed by its items
// unless a narrower count is stated. contrib/qsave-recovery/gen_profile_pins.py
// is an independent implementation of every encoding in this file.

#ifndef BITCOIN_CONSENSUS_QSAVE_DEPLOYMENT_H
#define BITCOIN_CONSENSUS_QSAVE_DEPLOYMENT_H

#include <primitives/transaction.h>
#include <script/script.h>
#include <uint256.h>

#include <cstdint>
#include <vector>

namespace QSAVE {

struct QSAVEProductionProfile; // consensus/qsave/profile.h
namespace recovery {
struct QSAVERecoveryProfile; // consensus/qsave/recovery/profile.h
}

// ---------------------------------------------------------------------
// Post-quantum-native registry
// ---------------------------------------------------------------------

//! One native-path entry: the eleven fields of the BIP's logical form, in its
//! order.
struct QSAVENativePathEntry {
    uint256 native_path_id;
    uint16_t native_path_version{0};
    uint256 output_and_executed_path_rule_hash;
    uint256 authorization_statement_hash;
    uint256 verifier_id;
    uint256 verifier_program_hash;
    uint256 transaction_message_id;
    uint256 canonical_encoding_id;
    uint256 cost_table_id;
    uint256 test_vector_suite_id;
    uint256 activation_id;
};

//! The executable half of an entry's output_and_executed_path_rule_hash. An
//! implementation is registered under the hash it implements. The entry
//! classifies the EXECUTED authorization path, never the address family or
//! the outer output alone: two spends of one output may be in different
//! classes.
class IQSAVENativePathRule
{
public:
    virtual ~IQSAVENativePathRule() = default;
    //! True iff an output with this scriptPubKey can be spent through the
    //! native path. Used for release destinations (an output, not a spend).
    virtual bool MatchesOutput(const CScript& script_pub_key) const = 0;
    //! True iff this spend of `prevout` executes the native path.
    virtual bool MatchesExecutedPath(const CTxOut& prevout, const CTxIn& txin) const = 0;
};

//! Replace-only process registry, keyed by rule hash (same pattern as the
//! verifier registry). The pointer must outlive the process.
void RegisterQSAVENativePathRule(const uint256& rule_hash, const IQSAVENativePathRule* rule);
const IQSAVENativePathRule* GetQSAVENativePathRule(const uint256& rule_hash);

//! True iff the spend executes the path of some registry entry whose rule
//! resolves. An EMPTY registry is valid and matches nothing. An entry whose
//! rule does not resolve matches nothing (the input stays unmigrated; startup
//! refuses such a profile).
bool MatchesNativeExecutedPath(const std::vector<QSAVENativePathEntry>& registry,
                               const CTxOut& prevout, const CTxIn& txin);
//! True iff the output can be spent through some registry entry's path.
bool MatchesNativeOutput(const std::vector<QSAVENativePathEntry>& registry,
                         const CScript& script_pub_key);

std::vector<unsigned char> EncodeNativeRegistry(const std::vector<QSAVENativePathEntry>& registry);
uint256 ComputeNativeRegistryHash(const std::vector<QSAVENativePathEntry>& registry);

// ---------------------------------------------------------------------
// Cost table, automatic-factor registry, mandatory-factor policy
// ---------------------------------------------------------------------

//! Cost table content: every row of profile.cost_table, then the per-tx and
//! per-block consensus cost ceilings the rows are bounded by.
std::vector<unsigned char> EncodeCostTable(const QSAVEProductionProfile& profile);
uint256 ComputeCostTableId(const QSAVEProductionProfile& profile);

//! Activation mode of an automatic-factor registry entry (BIP vocabulary).
//! Every entry in this tree is OPTIONAL: it authorizes a normal spend when
//! supplied. Which factors a source class accepts, and what happens without
//! one, is the mandatory-factor policy.
enum class FactorActivationMode : uint8_t {
    OPTIONAL = 0,
    MANDATORY = 1,
};

//! Automatic-factor registry content: one entry per proof system, in profile
//! order.
std::vector<unsigned char> EncodeAutomaticFactorRegistry(const QSAVEProductionProfile& profile);
uint256 ComputeAutomaticFactorRegistryHash(const QSAVEProductionProfile& profile);

//! Consequence for an input of a source class that satisfies no accepted
//! factor. One value exists: protective recovery.
enum class NoFactorConsequence : uint8_t {
    PROTECTIVE_RECOVERY = 1,
};

//! Mandatory-factor policy content: for every universal-scope script class,
//! enum-ascending, the (proof_system_id, auth_mode) pairs accepted for it and
//! the consequence when none is satisfied.
std::vector<unsigned char> EncodeMandatoryFactorPolicy(const QSAVEProductionProfile& profile);
uint256 ComputeMandatoryFactorPolicyHash(const QSAVEProductionProfile& profile);

// ---------------------------------------------------------------------
// Deployment profile
// ---------------------------------------------------------------------

//! The sixteen fields of the BIP's deployment profile, in its order.
struct QSAVEDeploymentProfile {
    uint16_t profile_version{0};
    uint256 network_id;
    uint256 activation_id;
    int32_t optional_height{0};
    int32_t enforcement_height{0};
    int32_t watermark_cutoff_height{0};
    uint8_t scope_mode{0};
    uint256 post_quantum_native_registry_hash;
    uint256 automatic_factor_registry_hash;
    uint256 mandatory_factor_policy_hash;
    uint256 recovery_profile_hash;
    uint256 carrier_format_id;
    int64_t maximum_recovery_fee_rate{0};
    int64_t maximum_recovery_absolute_fee{0};
    uint256 consensus_cost_table_id;
    uint256 test_vector_suite_id;
    //! The optional-stage switch. PROVISIONAL. 0: consensus from the optional
    //! height (the default). 1: relay-only before enforcement.
    //! Not one of the BIP's sixteen fields. It is encoded as one trailing
    //! byte, and only when it is not 0, so the encoding and the hash of every
    //! profile that uses the default are what they were before the switch
    //! existed. If the switch is kept, the field needs a fixed place in the
    //! BIP's list and the pinned hashes must be regenerated.
    uint8_t optional_stage_mode{0};

    std::vector<unsigned char> CanonicalEncode() const;
};

//! Assemble the deployment profile from the base profile and its recovery
//! extension. Reads the STORED hashes of `rec` (it does not recompute them;
//! ValidateRecoveryProfile does).
QSAVEDeploymentProfile BuildDeploymentProfile(const QSAVEProductionProfile& base,
                                              const recovery::QSAVERecoveryProfile& rec);

uint256 ComputeDeploymentProfileHash(const QSAVEDeploymentProfile& deployment);

} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_DEPLOYMENT_H
