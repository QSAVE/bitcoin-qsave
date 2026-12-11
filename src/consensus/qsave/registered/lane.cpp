// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/registered/lane.h>

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/errors.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/routes/route_iface.h>
#include <consensus/qsave/registered/multisig_factor.h>
#include <consensus/qsave/registered/record.h>
#include <consensus/qsave/verifier_iface.h>
#include <hash.h>
#include <tinyformat.h>

#include <algorithm>
#include <map>
#include <string>

namespace QSAVE::registered {

namespace {

uint256 Tagged(const std::string& tag, const uint256& registry_hash)
{
    HashWriter hasher{TaggedHash(tag)};
    hasher << registry_hash;
    return hasher.GetSHA256();
}

//! A store that holds the one answer Phase A read. Phase B verifies against
//! it and never reaches the chainstate database.
class SnapshotStore final : public AnchorStore
{
public:
    SnapshotStore(const uint256& record_id, const std::optional<Anchor>& anchor) : m_record_id{record_id}, m_anchor{anchor} {}
    std::optional<Anchor> ReadAnchor(const uint256& record_id) const override
    {
        if (record_id != m_record_id) return std::nullopt;
        return m_anchor;
    }

private:
    const uint256 m_record_id;
    const std::optional<Anchor> m_anchor;
};

//! The same for a multisignature factor: every signer record's answer.
class MapSnapshotStore final : public AnchorStore
{
public:
    explicit MapSnapshotStore(const std::map<uint256, std::optional<Anchor>>& anchors) : m_anchors{anchors} {}
    std::optional<Anchor> ReadAnchor(const uint256& record_id) const override
    {
        const auto it = m_anchors.find(record_id);
        return it == m_anchors.end() ? std::nullopt : it->second;
    }

private:
    const std::map<uint256, std::optional<Anchor>>& m_anchors;
};

//! The descriptor that covers claim `claim_index`, if exactly that claim.
const QSAVEProofDescriptor* DescriptorOfClaim(const QSAVEBundle& bundle, uint32_t claim_index)
{
    for (const QSAVEProofDescriptor& desc : bundle.proof_descriptors) {
        if (desc.first_claim_index == claim_index && desc.claim_count == 1) return &desc;
    }
    return nullptr;
}

} // namespace

uint256 LaneVerifierId(const uint256& registry_hash)
{
    return Tagged("QSAVE/v1/registered-route/verifier-id", registry_hash);
}

uint256 LaneProofShapeId(const uint256& registry_hash)
{
    return Tagged("QSAVE/v1/registered-route/proof-shape", registry_hash);
}

int64_t LanePerClaimCost(const Registry& registry)
{
    int64_t cost{0};
    for (const RegistryEntry& e : registry.entries) cost = std::max<int64_t>(cost, e.verify_cost);
    return cost;
}

void ApplyLane(QSAVEProductionProfile& profile, const Registry& registry)
{
    ProofSystemProfile ps;
    ps.proof_system_id = REGISTERED_LANE_PROOF_SYSTEM_ID;
    ps.verifier_id = LaneVerifierId(registry.hash);
    ps.verifier_program_hash = Tagged("QSAVE/v1/registered-route/verifier-program", registry.hash);
    ps.proof_shape_id = LaneProofShapeId(registry.hash);
    // One descriptor per claim. A single-input spend is PER_TRANSACTION (one
    // descriptor covering its one claim); a spend of several inputs is
    // PER_AUTH_GROUP with one descriptor per claim.
    ps.aggregation_modes = {AggregationMode::PER_TRANSACTION, AggregationMode::PER_AUTH_GROUP};
    ps.production_aggregation_required = false;
    ps.proof_public_input_layout_hash = Tagged("QSAVE/v1/registered-route/public-input-layout", registry.hash);
    ps.expected_proof_length = nullptr; // the factor's lengths are checked by the verifier, step 1
    ps.direct_auth_modes = {AuthMode::HD_WALLET_ROOT};
    profile.proof_systems.push_back(ps);
    // For the reporters (profile.h DeclaredFactorPath): the lane takes a
    // multisignature script exactly under a registry that admits the records.
    profile.registered_lane_takes_multisig = RegistryAdmitsMultisig(registry);

    if (std::find(profile.direct_auth_modes.begin(), profile.direct_auth_modes.end(),
                  AuthMode::HD_WALLET_ROOT) == profile.direct_auth_modes.end()) {
        profile.direct_auth_modes.push_back(AuthMode::HD_WALLET_ROOT);
        QSAVEPublicInputLayout layout;
        layout.layout_id = Tagged("QSAVE/v1/registered-route/layout-hd-wallet-root", registry.hash);
        layout.auth_mode = AuthMode::HD_WALLET_ROOT;
        profile.public_input_layouts.push_back(layout);
    }

    for (const AggregationMode mode : ps.aggregation_modes) {
        QSAVECostTableEntry entry;
        entry.verifier_id = ps.verifier_id;
        entry.proof_shape_id = ps.proof_shape_id;
        entry.aggregation_mode = mode;
        entry.fixed_cost = 0;
        entry.per_claim_cost = LanePerClaimCost(registry);
        QSAVECostTableEntry::SurchargeRange range;
        range.first_claim_count = 1;
        range.last_claim_count = profile.consensus_limits.max_inputs_per_tx;
        range.surcharge = 0;
        entry.piecewise_surcharge.push_back(range);
        profile.cost_table.push_back(entry);
    }

    profile.watermark_cutoff_height = registry.watermark_cutoff_height;
}

namespace {
class LaneGuardVerifier final : public IQSAVEVerifier
{
public:
    bool Verify(const QSAVEProofVerifyInputs&) const override { return false; }
    uint64_t ExpectedProofLength(const uint256&, const uint256&, AggregationMode, uint32_t) const override { return 0; }
    std::vector<AuthMode> SupportedAuthModes() const override { return {AuthMode::HD_WALLET_ROOT}; }
};
} // namespace

bool RegisterLaneGuardVerifier(ChainType chain)
{
    const std::shared_ptr<const Registry> registry = ActiveRegistry(chain);
    if (registry == nullptr) return false;
    static const LaneGuardVerifier guard;
    RegisterQSAVEVerifier(LaneVerifierId(registry->hash), &guard);
    return true;
}

uint256 LaneReleaseVerifierId(const uint256& registry_hash)
{
    return Tagged("QSAVE/v1/registered-route/release-verifier-id", registry_hash);
}

uint256 ExpectedCommitmentForRelease(const LaneContext& ctx, std::span<const unsigned char> artifact, int release_height)
{
    if (ctx.registry == nullptr || ctx.anchors == nullptr) return uint256{};
    std::span<const unsigned char> record;
    if (!FactorRecord(artifact, record) || record.size() < 48) return uint256{};
    const std::optional<Anchor> anchor = ctx.anchors->Get(RecordId(record));
    if (!anchor) return uint256{};
    if (!ctx.registry->HeightWithinCutoff(anchor->height)) return uint256{};
    if (anchor->height >= release_height) return uint256{};
    return uint256{record.subspan(16, 32)};
}

namespace {
class LaneReleaseVerifier final : public recovery::IRecoveryProofVerifier
{
public:
    explicit LaneReleaseVerifier(std::shared_ptr<const Registry> registry) : m_registry{std::move(registry)} {}

    bool CheckStructure(const recovery::RecoveryProofInputs& in) const override
    {
        if (in.interface_version != recovery::RECOVERY_PROOF_INTERFACE_VERSION) return false;
        if (in.verifier_id != LaneReleaseVerifierId(m_registry->hash)) return false;
        // One owner, one registration: one item with one source
        // (ReleaseRule::SINGLE_SOURCE, the only rule a registry can state).
        if (in.items.size() != 1 || in.items[0].sources.size() != 1) return false;
        if (in.message.IsNull() || in.tx_digest.IsNull()) return false;
        // No expected commitment: the anchor index holds no anchor for the
        // record within advance registration and below the release height, so no factor
        // can verify (Verify refuses the same input at its step 5). Refused
        // here, in Phase A, because Phase A is what the mempool re-runs on
        // every tip change: a release whose anchor a reorganisation removed
        // then leaves the mempool instead of reaching a block template.
        if (in.items[0].expected_commitment.IsNull()) return false;
        std::span<const unsigned char> record;
        return FactorRecord(in.proof, record);
    }

    bool Verify(const recovery::RecoveryProofInputs& in) const override
    {
        if (!CheckStructure(in)) return false;
        const recovery::RecoveryProofItem& item = in.items[0];
        // What the factor signs is the single item's message, which the
        // release rules computed over the exact transaction.
        if (in.message != item.item_message) return false;
        const std::vector<unsigned char>& source_script = item.sources[0].script_pub_key;
        const FactorVerdict verdict = VerifyRegisteredFactorForCommitment(
            *m_registry, item.expected_commitment, source_script, in.message, in.proof);
        return verdict.status == FactorStatus::PRESENT;
    }

private:
    const std::shared_ptr<const Registry> m_registry;
};
} // namespace

bool RegisterLaneReleaseVerifier(ChainType chain)
{
    const std::shared_ptr<const Registry> registry = ActiveRegistry(chain);
    if (registry == nullptr) return false;
    // One verifier per registry, kept for the life of the process (the
    // registry holds raw pointers). Startup registers one; tests may register more.
    static std::map<uint256, std::unique_ptr<LaneReleaseVerifier>> verifiers;
    auto& slot = verifiers[registry->hash];
    if (!slot) slot = std::make_unique<LaneReleaseVerifier>(registry);
    recovery::RegisterRecoveryProofVerifier(LaneReleaseVerifierId(registry->hash), slot.get());
    return true;
}

uint256 LaneReleaseGuardVerifierId()
{
    return Tagged("QSAVE/v1/registered-route/release-verifier-id/no-registry", uint256{});
}

namespace {
class LaneReleaseGuardVerifier final : public recovery::IRecoveryProofVerifier
{
public:
    bool CheckStructure(const recovery::RecoveryProofInputs&) const override { return false; }
    bool Verify(const recovery::RecoveryProofInputs&) const override { return false; }
};
} // namespace

bool RegisterLaneReleaseGuardVerifier(ChainType chain)
{
    if (chain != ChainType::REGTEST) return false;
    static const LaneReleaseGuardVerifier guard;
    recovery::RegisterRecoveryProofVerifier(LaneReleaseGuardVerifierId(), &guard);
    return true;
}

bool IsLaneOf(const ProofSystemProfile& ps, const Registry& registry)
{
    return ps.proof_system_id == REGISTERED_LANE_PROOF_SYSTEM_ID &&
           ps.verifier_id == LaneVerifierId(registry.hash) &&
           ps.proof_shape_id == LaneProofShapeId(registry.hash);
}

std::optional<std::vector<unsigned char>> BundleFactorCarrier::FactorBytes(const CTransaction& tx, unsigned int input_index) const
{
    if (input_index >= tx.vin.size()) return std::nullopt;
    for (uint32_t k = 0; k < m_bundle.claims.size(); ++k) {
        const QSAVEClaim& claim = m_bundle.claims[k];
        if (claim.input_index != input_index) continue;
        // The claim must name this very input (Phase A also requires it).
        if (claim.prevout != tx.vin[input_index].prevout) return std::nullopt;
        const QSAVEProofDescriptor* desc = DescriptorOfClaim(m_bundle, k);
        if (desc == nullptr || desc->proof_payload_index >= m_bundle.proofs.size()) return std::nullopt;
        return m_bundle.proofs[desc->proof_payload_index];
    }
    return std::nullopt;
}

bool IsLaneMultisigType(PrevoutScriptType type)
{
    return type == PrevoutScriptType::P2WSH || type == PrevoutScriptType::P2SH_LEGACY_SCRIPT;
}

bool SnapshotLane(const QSAVEBundle& bundle, const ProofSystemProfile& ps, const LaneContext* ctx,
                  int spend_height, LaneSnapshot& out, const char*& reason, int64_t* extra_cost)
{
    out = LaneSnapshot{};
    if (extra_cost != nullptr) *extra_cost = 0;
    // Fail closed: no registry, no index, or a registry that is not the one
    // this profile was built for.
    if (ctx == nullptr || ctx->registry == nullptr || ctx->anchors == nullptr || !IsLaneOf(ps, *ctx->registry)) {
        reason = errors::QSAVE_REGISTERED_FACTOR_INVALID;
        return false;
    }
    // One descriptor per claim, in claim order.
    if (bundle.proof_descriptors.size() != bundle.claims.size()) {
        reason = errors::QSAVE_REGISTERED_FACTOR_INVALID;
        return false;
    }
    out.registry = ctx->registry;
    out.spend_height = spend_height;
    out.anchors.reserve(bundle.claims.size());
    for (uint32_t k = 0; k < bundle.claims.size(); ++k) {
        const QSAVEProofDescriptor* desc = DescriptorOfClaim(bundle, k);
        if (desc == nullptr || desc->proof_payload_index >= bundle.proofs.size()) {
            reason = errors::QSAVE_REGISTERED_FACTOR_INVALID;
            return false;
        }
        // Framing only. A factor whose record cannot even be framed has no
        // anchor; Phase B then reports the framing failure itself.
        std::span<const unsigned char> record;
        if (FactorRecord(bundle.proofs[desc->proof_payload_index], record)) {
            out.anchors.push_back(ctx->anchors->Get(RecordId(record)));
        } else {
            out.anchors.push_back(std::nullopt);
        }
        // The multisignature factor: the same for a factor that frames as a
        // multisignature factor, one answer for each signer record, and the
        // verifications the cost table did not charge.
        out.multisig_anchors.emplace_back();
        std::vector<std::pair<uint8_t, std::span<const unsigned char>>> signer_records;
        if (MultisigFactorRecords(bundle.proofs[desc->proof_payload_index], signer_records)) {
            for (const auto& [position, signer_record] : signer_records) {
                const uint256 id = RecordId(signer_record);
                out.multisig_anchors.back().emplace(id, ctx->anchors->Get(id));
            }
            if (extra_cost != nullptr && signer_records.size() > 1) {
                *extra_cost += static_cast<int64_t>(signer_records.size() - 1) * LanePerClaimCost(*ctx->registry);
            }
        }
    }
    return true;
}

bool VerifyLaneClaim(const LaneSnapshot& snapshot, const QSAVEBundle& bundle, const CTransaction& tx,
                     uint32_t claim_index, const CTxOut& spent_output, const uint256& message,
                     std::string& debug, const std::vector<CTxOut>* all_spent_outputs)
{
    if (snapshot.registry == nullptr || claim_index >= bundle.claims.size() || claim_index >= snapshot.anchors.size()) {
        debug = "registered lane: no snapshot for the claim";
        return false;
    }
    const QSAVEClaim& claim = bundle.claims[claim_index];
    const BundleFactorCarrier carrier{bundle};

    // A registered Taproot input. The registered factor authorizes the transaction: the
    // record is for the output's script, and the Profile S signature is over
    // the per-input message of this exact transaction. Which Taproot path
    // the input executes is not constrained here: the key path and every
    // script path keep working, as before the fork. A key-path-only rule is
    // rejected because it would break spends that are valid today. Where the
    // internal key is shared among several parties, the registered signing
    // key sits in one wallet.

    // The multisignature factor: a claim for a P2WSH or legacy P2SH output is
    // answered by a multisignature factor and by nothing else. Every signer
    // the old rules count must have registered, and each signs this message.
    if (IsLaneMultisigType(claim.prevout_script_type)) {
        if (all_spent_outputs == nullptr || all_spent_outputs->size() != tx.vin.size() ||
            claim_index >= snapshot.multisig_anchors.size()) {
            debug = strprintf("registered multisignature factor, input %u: no snapshot for the claim", claim.input_index);
            return false;
        }
        const std::optional<std::vector<unsigned char>> factor = carrier.FactorBytes(tx, claim.input_index);
        std::vector<std::pair<uint8_t, std::span<const unsigned char>>> signer_records;
        if (!factor.has_value() || !MultisigFactorRecords(*factor, signer_records)) {
            debug = strprintf("registered multisignature factor, input %u, step 0: factor-does-not-frame", claim.input_index);
            return false;
        }
        const MapSnapshotStore store{snapshot.multisig_anchors[claim_index]};
        const AnchorIndex anchors{store};
        const MultisigVerdict verdict = CheckMultisigInput(
            *snapshot.registry, anchors, carrier, tx, claim.input_index, *all_spent_outputs, message,
            snapshot.spend_height, /*enforcement_height=*/snapshot.spend_height);
        if (verdict.status != FactorStatus::PRESENT) {
            debug = strprintf("registered multisignature factor, input %u, step %d: %s", claim.input_index, verdict.step, verdict.reason);
            return false;
        }
        if (claim.commitment_id != MultisigClaimCommitment(signer_records)) {
            debug = strprintf("registered multisignature factor, input %u: claim commitment is not the commitment of the signers' records", claim.input_index);
            return false;
        }
        return true;
    }


    // The index, as Phase A read it for this claim's record.
    uint256 record_id; // null when the factor has no framed record; the store then answers nothing
    const std::optional<std::vector<unsigned char>> factor = carrier.FactorBytes(tx, claim.input_index);
    std::span<const unsigned char> record;
    const bool framed = factor.has_value() && FactorRecord(*factor, record);
    if (framed) record_id = RecordId(record);
    const SnapshotStore store{record_id, framed ? snapshot.anchors[claim_index] : std::nullopt};
    const AnchorIndex anchors{store};

    const FactorVerdict verdict = CheckRegisteredInput(
        *snapshot.registry, anchors, carrier, tx, claim.input_index, spent_output, message,
        snapshot.spend_height, /*enforcement_height=*/snapshot.spend_height);
    if (verdict.status != FactorStatus::PRESENT) {
        debug = strprintf("registered factor, input %u, step %d: %s", claim.input_index, verdict.step, verdict.reason);
        return false;
    }
    // The claim's commitment is the record's. It is hashed into the message
    // the signature covers, so this ties the signed claim to the record that
    // was opened.
    if (!framed || record.size() < 48 || !std::equal(record.begin() + 16, record.begin() + 48, claim.commitment_id.begin())) {
        debug = strprintf("registered factor, input %u: claim commitment is not the record's commitment root", claim.input_index);
        return false;
    }
    return true;
}

} // namespace QSAVE::registered
