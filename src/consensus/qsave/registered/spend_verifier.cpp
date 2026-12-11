// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/registered/spend_verifier.h>

#include <consensus/qsave/registered/bip322.h>
#include <consensus/qsave/registered/record.h>
#include <consensus/qsave/seedproof/qd4_reconstruct.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <initializer_list>

namespace QSAVE::registered {

namespace recon = QSAVE::seedproof::qd4recon;

namespace {

using Hash32 = std::array<unsigned char, 32>;

FactorVerdict Absent(int step, const char* reason, uint32_t cost = 0)
{
    return FactorVerdict{FactorStatus::ABSENT, step, reason, cost};
}

//! Take `n` bytes from the front of `s`; false if there are fewer.
bool Take(std::span<const unsigned char>& s, size_t n, std::span<const unsigned char>& out)
{
    if (s.size() < n) return false;
    out = s.first(n);
    s = s.subspan(n);
    return true;
}

bool TakeLen(std::span<const unsigned char>& s, size_t width, size_t& len)
{
    std::span<const unsigned char> b;
    if (!Take(s, width, b)) return false;
    len = 0;
    for (size_t i = 0; i < width; ++i) len |= size_t{b[i]} << (8 * i);
    return true;
}

} // namespace

std::vector<unsigned char> EncodeFactor(std::span<const unsigned char> record,
                                        std::span<const unsigned char> commitment_blind,
                                        std::span<const unsigned char> source_proof,
                                        std::span<const unsigned char> public_key,
                                        std::span<const unsigned char> signature)
{
    std::vector<unsigned char> v;
    v.push_back(static_cast<unsigned char>(record.size()));
    v.insert(v.end(), record.begin(), record.end());
    v.insert(v.end(), commitment_blind.begin(), commitment_blind.end());
    v.push_back(static_cast<unsigned char>(source_proof.size()));
    v.push_back(static_cast<unsigned char>(source_proof.size() >> 8));
    v.insert(v.end(), source_proof.begin(), source_proof.end());
    v.push_back(static_cast<unsigned char>(public_key.size()));
    v.push_back(static_cast<unsigned char>(public_key.size() >> 8));
    v.insert(v.end(), public_key.begin(), public_key.end());
    for (int i = 0; i < 4; ++i) v.push_back(static_cast<unsigned char>(signature.size() >> (8 * i)));
    v.insert(v.end(), signature.begin(), signature.end());
    return v;
}

std::vector<unsigned char> EncodeBatchFactor(std::span<const unsigned char> record,
                                             uint8_t leaf_index,
                                             std::span<const unsigned char> merkle_path,
                                             std::span<const unsigned char> commitment_blind,
                                             std::span<const unsigned char> source_proof,
                                             std::span<const unsigned char> public_key,
                                             std::span<const unsigned char> signature)
{
    // The single-record layout with the batch fields put in after the record.
    const std::vector<unsigned char> single = EncodeFactor(record, commitment_blind, source_proof, public_key, signature);
    const size_t after_record = 1 + record.size();
    std::vector<unsigned char> v(single.begin(), single.begin() + after_record);
    v.push_back(leaf_index);
    v.push_back(static_cast<unsigned char>(merkle_path.size() / 32));
    v.insert(v.end(), merkle_path.begin(), merkle_path.end());
    v.insert(v.end(), single.begin() + after_record, single.end());
    return v;
}

namespace {

//! The one source profile (QD4 record byte 7) the single-key steps implement:
//! QD4-BIP322-FULL-v1.
constexpr uint8_t SOURCE_PROFILE_SINGLE_KEY = 0x01;

//! The six steps. Step 5 (the record's anchor) is answered by `step5`, which
//! is given the record bytes and its parsed view and returns nullptr if the
//! step passes or the reason it fails. Everything else is a pure function of
//! the arguments.
template <typename Step5>
FactorVerdict VerifyFactorSteps(const Registry& registry,
                                const Step5& step5,
                                std::span<const unsigned char> spent_script,
                                const uint256& transaction_message,
                                std::span<const unsigned char> factor)
{
    // ---- Framing, and the record's own structure (the QD4 record format).
    std::span<const unsigned char> rest{factor}, record, blind, proof, public_key, signature, merkle_path;
    size_t record_len, proof_len, pk_len, sig_len, leaf_index{0}, path_count{0};
    if (!TakeLen(rest, 1, record_len)) return Absent(0, "factor-truncated");
    if (record_len != RECORD_BYTES_PRIVATE && record_len != RECORD_BYTES_CHECKABLE) return Absent(0, "factor-bad-record-length");
    if (!Take(rest, record_len, record)) return Absent(0, "factor-truncated");
    RecordView view;
    if (!CheckRecordStructure(record, registry, view)) return Absent(0, "record-structure");
    const RegistryEntry* entry = registry.Find(view.authority_profile);
    if (entry == nullptr) return Absent(0, "record-structure"); // CheckRecordStructure already requires it
    const bool batch = view.format_id == 0x42;
    if (batch) {
        // The leaf index and the Merkle path, present for a batch record and only for one.
        if (!TakeLen(rest, 1, leaf_index)) return Absent(0, "factor-truncated");
        if (leaf_index >= BATCH_LEAVES) return Absent(0, "factor-bad-leaf-index");
        if (!TakeLen(rest, 1, path_count)) return Absent(0, "factor-truncated");
        if (path_count != BATCH_PATH_STEPS) return Absent(0, "factor-bad-merkle-path-length");
        if (!Take(rest, BATCH_PATH_STEPS * 32, merkle_path)) return Absent(0, "factor-truncated");
    }
    if (!Take(rest, 32, blind)) return Absent(0, "factor-truncated");
    if (!TakeLen(rest, 2, proof_len)) return Absent(0, "factor-truncated");
    if (proof_len == 0 || proof_len > MAX_SOURCE_PROOF_BYTES) return Absent(0, "factor-bad-source-proof-length");
    if (!Take(rest, proof_len, proof)) return Absent(0, "factor-truncated");

    // ---- Step 1: the public key and the signature have the fixed lengths of
    // the pinned parameter set. Checked on the stated lengths, before the bytes
    // are taken and before any hashing.
    if (!TakeLen(rest, 2, pk_len)) return Absent(0, "factor-truncated");
    if (pk_len != entry->public_key_bytes) return Absent(1, "public-key-length");
    if (!Take(rest, pk_len, public_key)) return Absent(0, "factor-truncated");
    if (!TakeLen(rest, 4, sig_len)) return Absent(0, "factor-truncated");
    if (sig_len != entry->signature_bytes) return Absent(1, "signature-length");
    if (!Take(rest, sig_len, signature)) return Absent(0, "factor-truncated");
    if (!rest.empty()) return Absent(0, "factor-trailing-bytes");
    const uint32_t cost = entry->verify_cost;

    // ---- Step 2: authority_hash from the revealed key and the profile byte.
    const Hash32 authority_hash = recon::ComputeAuthorityHash(view.authority_profile, public_key);

    // ---- Step 3: the leaf, rebuilt by the node from the record, the spent
    // script and the revealed values, must be the record's commitment_root.
    // Nothing about the asset or the claim is taken from the spender.
    // The source profile (record byte 7): these steps implement one,
    // QD4-BIP322-FULL-v1, for a single-key record. A registry may admit other
    // values for other verifiers (0x02, the multisignature signer's, is
    // verified in multisig_factor.cpp and never here); a record under any
    // other value is not a single-key factor.
    if (view.source_profile_id != SOURCE_PROFILE_SINGLE_KEY) return Absent(3, "source-profile-not-supported", cost);
    recon::HdLocator loc;
    if (!recon::ParseHdLocator(view.header_core, loc)) return Absent(3, "locator", cost);
    // The address index the leaf protects. For a batch record it is
    // item_index * 64 + leaf_index, which must stay a BIP32 non-hardened index.
    uint64_t address_index = loc.item_index;
    if (batch) {
        if (loc.item_index >= BATCH_ITEM_INDEX_LIMIT) return Absent(3, "batch-item-index-out-of-range", cost);
        address_index = uint64_t{loc.item_index} * BATCH_LEAVES + leaf_index;
    }
    if (address_index > 0x7fffffffULL) return Absent(3, "address-index-out-of-range", cost);
    const uint32_t leaf_index32 = static_cast<uint32_t>(leaf_index); // 0 for a single record
    if (loc.revision != 0) return Absent(3, "superseding-record-not-supported", cost);
    // The four single-key families of the QD4 record format. The spent script must have
    // the exact shape of the family the record's locator names.
    if (loc.source_family > MAX_SINGLE_KEY_SOURCE_FAMILY) return Absent(3, "source-family-not-supported", cost);
    if (!ScriptMatchesFamily(loc.source_family, spent_script)) return Absent(3, "source-family-script-mismatch", cost);
    // The QD4 record format: the address tag of a checkable record (format
    // 0x43) is recomputed from the network and the spent script and must be
    // the tag in the record. The tag is outside the checksum and outside the
    // leaf, so nothing else binds it.
    if (view.has_address_tag && ComputeAddressTag(view.network_id, spent_script) != view.address_tag) {
        return Absent(3, "address-tag-mismatch", cost);
    }
    recon::AssetDescriptor ad;
    ad.network_id = view.network_id;
    ad.source_family = loc.source_family;
    ad.account = loc.account;
    ad.change = loc.change;
    ad.address_index = address_index;
    ad.script_pub_key.assign(spent_script.begin(), spent_script.end());
    ad.scope = 0;
    const Hash32 asset_hash = recon::ComputeAssetHash(ad);
    const Hash32 claim_context_hash = recon::ComputeClaimContextHash(recon::ClaimContext{}); // register, no predecessor
    Hash32 source_proof_hash;
    {
        recon::CborMap m; // the QD4 source-control proof map: {0: 1, 1: bip322_full_signature}
        m.AddUintKeyUint(0, 1);
        m.AddUintKeyBytes(1, proof);
        const std::vector<unsigned char> cbor = m.Finalize();
        if (cbor.empty()) return Absent(3, "source-proof-encoding", cost);
        source_proof_hash = recon::TaggedHash("QD4/v1/source-control-proof", cbor);
    }
    Hash32 leaf_hash;
    {
        std::vector<unsigned char> body(view.header_core.begin(), view.header_core.end());
        body.insert(body.end(), 3, 0); // uint32_be(leaf_index); the index is below 64
        body.push_back(static_cast<unsigned char>(leaf_index32));
        for (const Hash32* h : std::initializer_list<const Hash32*>{&asset_hash, &authority_hash, &claim_context_hash, &source_proof_hash}) {
            body.insert(body.end(), h->begin(), h->end());
        }
        const Hash32 leaf_body_hash = recon::TaggedHash("QD4/v1/leaf-body", body);
        std::vector<unsigned char> leaf(blind.begin(), blind.end());
        leaf.insert(leaf.end(), leaf_body_hash.begin(), leaf_body_hash.end());
        leaf_hash = recon::TaggedHash("QD4/v1/leaf", leaf);
    }
    // A single record's root is the leaf. A batch record's root is reached by the
    // six ordered steps (the QD4 record format): bit `level` of the leaf index says
    // whether the node is the right child (the sibling is then on the left).
    Hash32 root = leaf_hash;
    if (batch) {
        for (size_t level = 0; level < BATCH_PATH_STEPS; ++level) {
            const std::span<const unsigned char> sibling = merkle_path.subspan(level * 32, 32);
            unsigned char pair[64];
            const bool node_is_right = ((leaf_index >> level) & 1) != 0;
            std::memcpy(pair + (node_is_right ? 32 : 0), root.data(), 32);
            std::memcpy(pair + (node_is_right ? 0 : 32), sibling.data(), 32);
            root = recon::TaggedHash("QD4/v1/merkle-node", pair);
        }
    }
    if (!std::equal(root.begin(), root.end(), view.commitment_root.begin())) return Absent(3, "commitment-does-not-open", cost);

    // ---- Step 4: the BIP322 source proof, over the registration message,
    // against the exact spent script.
    const Hash32 registration_message = recon::ComputeRegistrationMessage(view.header_core, leaf_index32, asset_hash, authority_hash, claim_context_hash);
    if (!VerifyBip322Full(loc.source_family, spent_script, registration_message, proof, Bip322Fields::DEFAULTS)) return Absent(4, "source-proof", cost);

    // ---- Step 5: the record's anchor satisfies the registry's cutoff_rule. Only
    // records mined within advance registration are in the index; the height is checked again
    // here, and the anchor must be below the spend. There is no
    // authenticated-successor rule (SuccessorRule::NONE).
    if (const char* const why = step5(record, view); why != nullptr) return Absent(5, why, cost);

    // ---- Step 6: the signature over the authorization message, under the
    // revealed key, by the verifier and parameter set the entry pins.
    uint256 authorization_message;
    if (!AuthorizationMessage(*entry, transaction_message, authorization_message)) return Absent(6, "message-layout", cost);
    if (!VerifyFactorSignature(*entry, public_key, authorization_message, signature)) return Absent(6, "signature", cost);

    return FactorVerdict{FactorStatus::PRESENT, 0, "", cost};
}

} // namespace

FactorVerdict VerifyRegisteredFactor(const Registry& registry,
                                     const AnchorIndex& anchors,
                                     std::span<const unsigned char> spent_script,
                                     const uint256& transaction_message,
                                     int spend_height,
                                     std::span<const unsigned char> factor)
{
    const auto step5 = [&](std::span<const unsigned char> record, const RecordView&) -> const char* {
        const std::optional<Anchor> anchor = anchors.Get(RecordId(record));
        if (!anchor) return "record-not-anchored";
        if (!registry.HeightWithinCutoff(anchor->height)) return "anchor-after-cutoff";
        if (anchor->height >= spend_height) return "anchor-not-before-spend";
        return nullptr;
    };
    return VerifyFactorSteps(registry, step5, spent_script, transaction_message, factor);
}

FactorVerdict VerifyRegisteredFactorForCommitment(const Registry& registry,
                                                  const uint256& expected_commitment,
                                                  std::span<const unsigned char> spent_script,
                                                  const uint256& transaction_message,
                                                  std::span<const unsigned char> factor)
{
    const auto step5 = [&](std::span<const unsigned char>, const RecordView& view) -> const char* {
        if (expected_commitment.IsNull()) return "no-expected-commitment";
        if (view.commitment_root != expected_commitment) return "commitment-not-the-anchored-one";
        return nullptr;
    };
    return VerifyFactorSteps(registry, step5, spent_script, transaction_message, factor);
}

bool FactorRecord(std::span<const unsigned char> factor, std::span<const unsigned char>& record)
{
    std::span<const unsigned char> rest{factor};
    size_t record_len;
    if (!TakeLen(rest, 1, record_len)) return false;
    if (record_len != RECORD_BYTES_PRIVATE && record_len != RECORD_BYTES_CHECKABLE) return false;
    return Take(rest, record_len, record);
}

FactorVerdict CheckRegisteredInput(const Registry& registry,
                                   const AnchorIndex& anchors,
                                   const FactorCarrier& carrier,
                                   const CTransaction& tx,
                                   unsigned int input_index,
                                   const CTxOut& spent_output,
                                   const uint256& transaction_message,
                                   int spend_height,
                                   int enforcement_height)
{
    if (spend_height < enforcement_height) return FactorVerdict{FactorStatus::RULE_NOT_ACTIVE, 0, "below-enforcement-height", 0};
    if (input_index >= tx.vin.size()) return Absent(0, "no-such-input");
    const std::optional<std::vector<unsigned char>> factor = carrier.FactorBytes(tx, input_index);
    if (!factor) return Absent(0, "no-factor-carried");
    const CScript& spk = spent_output.scriptPubKey;
    return VerifyRegisteredFactor(registry, anchors, std::span<const unsigned char>{spk.data(), spk.size()}, transaction_message, spend_height, *factor);
}

} // namespace QSAVE::registered
