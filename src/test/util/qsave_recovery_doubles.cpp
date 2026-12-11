// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

#include <test/util/qsave_recovery_doubles.h>

#include <consensus/qsave/recovery/routes/route_iface.h>
#include <consensus/qsave/registered/lane.h>
#include <consensus/qsave/verifier_iface.h>
#include <crypto/sha256.h>
#include <test/util/qsave_registered.h>
#include <test/util/qsave_route1_double.h>
#include <util/chaintype.h>

#include <algorithm>

namespace qsave_test {
namespace {

using QSAVE::recovery::IRecoveryProofVerifier;
using QSAVE::recovery::RecoveryProofInputs;

uint256 TH(const std::string& tag, const std::vector<unsigned char>& msg)
{
    uint256 tag_hash;
    CSHA256().Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size()).Finalize(tag_hash.begin());
    uint256 out;
    CSHA256().Write(tag_hash.begin(), 32).Write(tag_hash.begin(), 32).Write(msg.data(), msg.size()).Finalize(out.begin());
    return out;
}

//! Spend-side verifier that refuses every proof and declares no auth mode.
class RejectAllSpendDouble final : public QSAVE::IQSAVEVerifier
{
public:
    bool Verify(const QSAVE::QSAVEProofVerifyInputs&) const override { return false; }
    uint64_t ExpectedProofLength(const uint256&, const uint256&, QSAVE::AggregationMode, uint32_t) const override { return 0; }
    std::vector<QSAVE::AuthMode> SupportedAuthModes() const override { return {}; }
};

//! Route 2 double: the artifact is Cx(32) || proof(32) with
//! proof = TH("QSAVE/test/route2-double/proof/v1", secret || Cx || release_message)
//! and a public secret. The proof commits Cx and the whole release message,
//! so a changed destination or item list does not verify.
class Route2Double final : public IRecoveryProofVerifier
{
public:
    static uint256 ExpectedProof(const uint256& cx, const uint256& release_message)
    {
        const uint256 secret = TH("QSAVE/test/route2-double/secret/v1", {});
        std::vector<unsigned char> pre;
        pre.insert(pre.end(), secret.begin(), secret.end());
        pre.insert(pre.end(), cx.begin(), cx.end());
        pre.insert(pre.end(), release_message.begin(), release_message.end());
        return TH("QSAVE/test/route2-double/proof/v1", pre);
    }
    bool CheckStructure(const RecoveryProofInputs& inputs) const override
    {
        return inputs.interface_version == QSAVE::recovery::RECOVERY_PROOF_INTERFACE_VERSION &&
               !inputs.items.empty() && inputs.proof.size() == 64;
    }
    bool Verify(const RecoveryProofInputs& inputs) const override
    {
        if (!CheckStructure(inputs)) return false;
        uint256 cx, proof;
        std::copy(inputs.proof.begin(), inputs.proof.begin() + 32, cx.begin());
        std::copy(inputs.proof.begin() + 32, inputs.proof.end(), proof.begin());
        return proof == ExpectedProof(cx, inputs.message);
    }
};

class NativePathRuleDouble final : public QSAVE::IQSAVENativePathRule
{
public:
    bool MatchesOutput(const CScript& script_pub_key) const override
    {
        const std::vector<unsigned char> spk = NativeDoubleScriptPubKey();
        return script_pub_key.size() == spk.size() && std::equal(spk.begin(), spk.end(), script_pub_key.begin());
    }
    bool MatchesExecutedPath(const CTxOut& prevout, const CTxIn& txin) const override
    {
        if (!MatchesOutput(prevout.scriptPubKey)) return false;
        if (!txin.scriptSig.empty()) return false;
        const auto& stack = txin.scriptWitness.stack;
        return stack.size() == 1 && stack[0] == NativeDoubleLeaf();
    }
};

//! The rule hash commits to the rule's parameters.
uint256 NativeDoubleRuleHash()
{
    std::vector<unsigned char> msg = NativeDoubleScriptPubKey();
    uint256 leaf_hash;
    const std::vector<unsigned char> leaf = NativeDoubleLeaf();
    CSHA256().Write(leaf.data(), leaf.size()).Finalize(leaf_hash.begin());
    msg.insert(msg.end(), leaf_hash.begin(), leaf_hash.end());
    return TH("QSAVE/test/native-double/rule/v1", msg);
}

uint256 NativeDoubleVerifierId() { return TH("QSAVE/test/native-double/verifier/v1", {}); }

} // namespace

std::shared_ptr<const QSAVE::registered::Registry> TestRegistry()
{
    static const std::shared_ptr<const QSAVE::registered::Registry> registry{
        std::make_shared<const QSAVE::registered::Registry>(
            qsave_registered_test::MakeRegistry(slhdsa::ParamSet::SHA2_128S, TEST_REGISTRY_CUTOFF))};
    return registry;
}

uint256 Route1DoubleVerifierId() { return TH("QSAVE/test/route1-double/verifier/v1", {}); }
uint256 Route2DoubleVerifierId() { return TH("QSAVE/test/route2-double/verifier/v1", {}); }

std::vector<unsigned char> BuildRoute2DoubleArtifact(const uint256& cx, const uint256& release_message)
{
    const uint256 proof = Route2Double::ExpectedProof(cx, release_message);
    std::vector<unsigned char> artifact;
    artifact.insert(artifact.end(), cx.begin(), cx.end());
    artifact.insert(artifact.end(), proof.begin(), proof.end());
    return artifact;
}

std::vector<unsigned char> NativeDoubleScriptPubKey()
{
    std::vector<unsigned char> spk{0x52, 0x20};
    const uint256 prog = TH("QSAVE/test/native-double/spk/v1", {});
    spk.insert(spk.end(), prog.begin(), prog.end());
    return spk;
}

std::vector<unsigned char> NativeDoubleLeaf()
{
    static const std::string leaf{"QSAVE unit-test native leaf v1"};
    return std::vector<unsigned char>(leaf.begin(), leaf.end());
}

QSAVE::QSAVENativePathEntry NativeDoubleEntry(const QSAVE::QSAVEProductionProfile& base)
{
    QSAVE::QSAVENativePathEntry e;
    e.native_path_id = TH("QSAVE/test/native-double/id/v1", {});
    e.native_path_version = 1;
    e.output_and_executed_path_rule_hash = NativeDoubleRuleHash();
    e.authorization_statement_hash = TH("QSAVE/test/native-double/statement/v1", {});
    e.verifier_id = NativeDoubleVerifierId();
    e.verifier_program_hash = TH("QSAVE/test/native-double/program/v1", {});
    e.transaction_message_id = TH("QSAVE/test/native-double/message/v1", {});
    e.canonical_encoding_id = base.canonical_encoding_id;
    e.cost_table_id = TH("QSAVE/test/native-double/cost-table/v1", {});
    e.test_vector_suite_id = TH("QSAVE/test/native-double/vectors/v1", {});
    e.activation_id = base.activation_id;
    return e;
}

void RegisterRecoveryDoubles()
{
    static const RejectAllSpendDouble native_verifier;
    static const NativePathRuleDouble native_rule;
    static const Route1Double route1;
    static const Route2Double route2;
    QSAVE::RegisterQSAVEVerifier(NativeDoubleVerifierId(), &native_verifier);
    QSAVE::RegisterQSAVENativePathRule(NativeDoubleRuleHash(), &native_rule);
    QSAVE::recovery::RegisterRecoveryProofVerifier(Route1DoubleVerifierId(), &route1);
    QSAVE::recovery::RegisterRecoveryProofVerifier(Route2DoubleVerifierId(), &route2);
    // The real verifiers a profile built here may pin: the registered lane's
    // guard and release verifier for the registry in force, and the verifier
    // that refuses every release.
    QSAVE::registered::RegisterLaneGuardVerifier(ChainType::REGTEST);
    QSAVE::registered::RegisterLaneReleaseVerifier(ChainType::REGTEST);
    QSAVE::registered::RegisterLaneReleaseGuardVerifier(ChainType::REGTEST);
}

RecoveryDoublesScope::RecoveryDoublesScope() : registry{TestRegistry()}
{
    QSAVE::registered::SetActiveRegistry(ChainType::REGTEST, registry);
    RegisterRecoveryDoubles();
}

RecoveryDoublesScope::~RecoveryDoublesScope()
{
    QSAVE::registered::SetActiveRegistry(ChainType::REGTEST, nullptr);
}

std::optional<QSAVE::recovery::QSAVERecoveryProfile> BuildRecoveryExtension(const QSAVE::QSAVEProductionProfile& base,
                                                                            const ProfileOptions& options)
{
    using namespace QSAVE::recovery;
    std::optional<QSAVERecoveryProfile> rec =
        options.control != nullptr ? BuildRegtestRecoveryProfileWithControl(base, *options.control)
                                   : (options.delay_variant ? BuildRegtestRecoveryDelayVariantForTest(base)
                                                            : BuildRegtestRecoveryProfile(base));
    if (!rec.has_value()) return std::nullopt;
    if (options.control != nullptr && options.delay_variant) rec->rapid_recovery_delay_blocks = 3;
    for (QSAVERecoveryRouteConfig& route : rec->routes) {
        if (options.route_doubles) {
            route.verifier_id = route.route_number == 1 ? Route1DoubleVerifierId() : Route2DoubleVerifierId();
        } else if (route.route_number == 1) {
            const std::shared_ptr<const QSAVE::registered::Registry> registry = QSAVE::registered::ActiveRegistry(ChainType::REGTEST);
            route.verifier_id = registry != nullptr ? QSAVE::registered::LaneReleaseVerifierId(registry->hash)
                                                    : QSAVE::registered::LaneReleaseGuardVerifierId();
        } else {
            route.verifier_id = QSAVE::registered::LaneReleaseGuardVerifierId();
        }
    }
    if (options.with_native) rec->native_registry.push_back(NativeDoubleEntry(base));
    FinalizeRecoveryProfileHashes(*rec, base);
    return rec;
}

std::optional<QSAVE::QSAVEProductionProfile> BuildRecoveryProfile(int optional_height, int mandatory_height,
                                                                  const ProfileOptions& options, std::string* error)
{
    std::optional<QSAVE::QSAVEProductionProfile> profile =
        QSAVE::recovery::BuildRegtestBaseProfileForTest(optional_height, mandatory_height, options.pair_carrier, options.placement);
    if (!profile.has_value()) {
        if (error != nullptr) *error = "the base profile does not validate (is a RecoveryDoublesScope alive?)";
        return std::nullopt;
    }
    std::optional<QSAVE::recovery::QSAVERecoveryProfile> rec = BuildRecoveryExtension(*profile, options);
    std::string rec_error;
    if (!rec.has_value() || !QSAVE::recovery::ValidateRecoveryProfile(*rec, *profile, rec_error)) {
        if (error != nullptr) *error = rec_error;
        return std::nullopt;
    }
    profile->recovery = std::move(*rec);
    return profile;
}

} // namespace qsave_test
