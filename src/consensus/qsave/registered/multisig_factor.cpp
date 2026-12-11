// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/registered/multisig_factor.h>

#include <consensus/qsave/registered/bip322.h>
#include <consensus/qsave/registered/record.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <pubkey.h>
#include <script/script.h>

#include <algorithm>
#include <cstring>
#include <initializer_list>

namespace QSAVE::registered {

namespace recon = QSAVE::seedproof::qd4recon;

namespace {

MultisigVerdict Absent(int step, const char* reason, uint32_t cost = 0)
{
    MultisigVerdict v;
    v.status = FactorStatus::ABSENT;
    v.step = step;
    v.reason = reason;
    v.cost = cost;
    return v;
}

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

bool IsMultisigFamily(uint8_t family)
{
    return family == FAMILY_BARE_MULTISIG || family == FAMILY_P2SH_MULTISIG || family == FAMILY_P2WSH_MULTISIG;
}

SigVersion FamilySigVersion(uint8_t family)
{
    return family == FAMILY_P2WSH_MULTISIG ? SigVersion::WITNESS_V0 : SigVersion::BASE;
}

//! One signer's part, as parsed from the factor bytes.
struct ParsedEntry {
    uint8_t position{0};
    std::span<const unsigned char> record, blind, proof, public_key, signature;
    RecordView view;
    const RegistryEntry* entry{nullptr};
};

} // namespace

bool ParseMultisigPolicyScript(std::span<const unsigned char> script, MultisigPolicy& out)
{
    out = MultisigPolicy{};
    // OP_m, at least one key, OP_n, OP_CHECKMULTISIG.
    if (script.size() < 1 + 34 + 2) return false;
    const unsigned char op_m = script[0];
    if (op_m < OP_1 || op_m > OP_16) return false;
    size_t pos = 1;
    std::vector<std::vector<unsigned char>> keys;
    while (pos < script.size() && (script[pos] == 33 || script[pos] == 65)) {
        const size_t len = script[pos];
        if (pos + 1 + len > script.size()) return false;
        std::vector<unsigned char> key(script.begin() + pos + 1, script.begin() + pos + 1 + len);
        if (len == 33 && key[0] != 0x02 && key[0] != 0x03) return false;
        if (len == 65 && key[0] != 0x04) return false;
        if (!CPubKey(key).IsFullyValid()) return false;
        keys.push_back(std::move(key));
        if (keys.size() > MULTISIG_MAX_KEYS) return false;
        pos += 1 + len;
    }
    if (keys.empty() || pos + 2 != script.size()) return false;
    const unsigned char op_n = script[pos];
    if (op_n < OP_1 || op_n > OP_16) return false;
    if (script[pos + 1] != OP_CHECKMULTISIG) return false;
    const size_t m = op_m - OP_1 + 1;
    const size_t n = op_n - OP_1 + 1;
    if (n != keys.size() || m > n) return false;
    out.threshold = static_cast<uint8_t>(m);
    out.keys = std::move(keys);
    out.script.assign(script.begin(), script.end());
    return true;
}

std::vector<unsigned char> MultisigScriptPubKey(uint8_t family, std::span<const unsigned char> policy_script)
{
    switch (family) {
    case FAMILY_BARE_MULTISIG:
        return {policy_script.begin(), policy_script.end()};
    case FAMILY_P2SH_MULTISIG: {
        const uint160 h = Hash160(policy_script);
        std::vector<unsigned char> spk{OP_HASH160, 0x14};
        spk.insert(spk.end(), h.begin(), h.end());
        spk.push_back(OP_EQUAL);
        return spk;
    }
    case FAMILY_P2WSH_MULTISIG: {
        unsigned char h[CSHA256::OUTPUT_SIZE];
        CSHA256().Write(policy_script.data(), policy_script.size()).Finalize(h);
        std::vector<unsigned char> spk{OP_0, 0x20};
        spk.insert(spk.end(), h, h + sizeof(h));
        return spk;
    }
    default:
        return {};
    }
}

bool ReadMultisigSatisfaction(uint8_t family, const CTxIn& in, std::span<const unsigned char> spent_script,
                              MultisigSpendView& out, const char*& reason)
{
    out = MultisigSpendView{};
    reason = "satisfaction-shape";
    if (!IsMultisigFamily(family)) {
        reason = "source-family-not-supported";
        return false;
    }
    out.sigversion = FamilySigVersion(family);
    std::vector<std::vector<unsigned char>> items; // the dummy, the signatures, then (0x11, 0x12) the policy script
    if (family == FAMILY_P2WSH_MULTISIG) {
        if (!in.scriptSig.empty()) return false;
        items = in.scriptWitness.stack;
    } else {
        if (!in.scriptWitness.IsNull()) return false;
        CScript::const_iterator it = in.scriptSig.begin();
        while (it != in.scriptSig.end()) {
            opcodetype op;
            std::vector<unsigned char> data;
            if (!in.scriptSig.GetOp(it, op, data)) return false;
            if (op > OP_PUSHDATA4) return false;            // pushes only
            if (!CheckMinimalPush(data, op)) return false;  // one encoding
            items.push_back(std::move(data));
        }
    }
    std::span<const unsigned char> policy_script;
    size_t n_sig_items = items.size();
    if (family == FAMILY_BARE_MULTISIG) {
        policy_script = spent_script;
    } else {
        if (items.empty()) return false;
        policy_script = items.back();
        n_sig_items = items.size() - 1;
    }
    if (!ParseMultisigPolicyScript(policy_script, out.policy)) {
        reason = "policy-script-shape";
        return false;
    }
    const std::vector<unsigned char> expected_spk = MultisigScriptPubKey(family, policy_script);
    if (expected_spk.size() != spent_script.size() || !std::equal(expected_spk.begin(), expected_spk.end(), spent_script.begin())) {
        reason = "source-family-script-mismatch";
        return false;
    }
    // The dummy element, then exactly `threshold` signatures.
    if (n_sig_items != size_t{out.policy.threshold} + 1) return false;
    if (!items[0].empty()) return false;
    for (size_t i = 1; i < n_sig_items; ++i) {
        if (items[i].empty()) return false;
        out.signatures.push_back(items[i]);
    }
    reason = "";
    return true;
}

bool IdentifyMultisigSigners(const CTransaction& tx, unsigned int input_index, const std::vector<CTxOut>& spent_outputs,
                             const MultisigSpendView& view, std::vector<uint8_t>& positions)
{
    positions.clear();
    if (input_index >= tx.vin.size() || spent_outputs.size() != tx.vin.size()) return false;
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent_outputs}, /*force=*/true);
    const GenericTransactionSignatureChecker<CTransaction> checker(&tx, input_index, spent_outputs[input_index].nValue, txdata,
                                                                    MissingDataBehavior::FAIL);
    const CScript script_code(view.policy.script.begin(), view.policy.script.end());
    // The walk of OP_CHECKMULTISIG: signatures and keys in order; a key that
    // does not match the current signature is skipped and never tried again.
    size_t isig = 0, ikey = 0;
    const size_t nsig = view.signatures.size(), nkey = view.policy.keys.size();
    if (nsig != view.policy.threshold) return false;
    while (isig < nsig) {
        if (nsig - isig > nkey - ikey) return false; // more signatures left than keys
        if (checker.CheckECDSASignature(view.signatures[isig], view.policy.keys[ikey], script_code, view.sigversion)) {
            positions.push_back(static_cast<uint8_t>(ikey));
            ++isig;
        }
        ++ikey;
    }
    return true;
}

Hash32 MultisigSignerAssetHash(uint8_t network_id, uint8_t family, uint16_t account, uint8_t change, uint32_t address_index,
                               std::span<const unsigned char> script_pub_key, uint8_t position,
                               std::span<const unsigned char> policy_script)
{
    unsigned char policy_hash[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(policy_script.data(), policy_script.size()).Finalize(policy_hash);
    recon::CborMap m;
    m.AddUintKeyText(0, "bitcoin");
    m.AddUintKeyUint(1, network_id);
    m.AddUintKeyUint(2, family);
    m.AddUintKeyUint(3, account);
    m.AddUintKeyUint(4, change);
    m.AddUintKeyUint(5, address_index);
    m.AddUintKeyBytes(6, script_pub_key);
    m.AddUintKeyUint(7, 0);
    m.AddUintKeyUint(ASSET_KEY_SIGNER_POSITION, position);
    m.AddUintKeyBytes(ASSET_KEY_POLICY_SCRIPT_HASH, policy_hash);
    return recon::TaggedHash("QD4/v1/asset", m.Finalize());
}

Hash32 MultisigSourceProofHash(std::span<const unsigned char> signer_proof)
{
    recon::CborMap m;
    m.AddUintKeyUint(0, SOURCE_PROOF_TYPE_MULTISIG_SIGNER);
    m.AddUintKeyBytes(1, signer_proof);
    return recon::TaggedHash("QD4/v1/source-control-proof", m.Finalize());
}

bool MultisigSignerProofSighash(uint8_t family, std::span<const unsigned char> script_pub_key,
                                std::span<const unsigned char> policy_script,
                                std::span<const unsigned char> registration_message, uint256& sighash)
{
    if (!IsMultisigFamily(family)) return false;
    const CMutableTransaction to_spend = Bip322ToSpend(script_pub_key, registration_message);
    const CMutableTransaction to_sign = Bip322ToSign(to_spend);
    const CScript script_code(policy_script.begin(), policy_script.end());
    sighash = SignatureHash(script_code, to_sign, 0, SIGHASH_ALL, /*amount=*/CAmount{0}, FamilySigVersion(family));
    return true;
}

bool VerifyMultisigSignerProof(uint8_t family, std::span<const unsigned char> script_pub_key,
                               std::span<const unsigned char> policy_script,
                               std::span<const unsigned char> classical_key,
                               std::span<const unsigned char> registration_message,
                               std::span<const unsigned char> signer_proof)
{
    if (signer_proof.size() < 9 || signer_proof.size() > 73) return false;
    if (signer_proof.back() != SIGHASH_ALL) return false;
    const std::vector<unsigned char> sig_with_type(signer_proof.begin(), signer_proof.end());
    ScriptError err;
    if (!CheckSignatureEncoding(sig_with_type, SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_LOW_S | SCRIPT_VERIFY_STRICTENC, &err)) return false;
    uint256 sighash;
    if (!MultisigSignerProofSighash(family, script_pub_key, policy_script, registration_message, sighash)) return false;
    const CPubKey key(classical_key);
    if (!key.IsFullyValid()) return false;
    const std::vector<unsigned char> der(signer_proof.begin(), signer_proof.end() - 1);
    return key.Verify(sighash, der);
}

std::vector<unsigned char> EncodeMultisigFactor(uint8_t family, const std::vector<MultisigFactorEntry>& entries)
{
    std::vector<unsigned char> v{MULTISIG_FACTOR_VERSION, family, static_cast<unsigned char>(entries.size())};
    for (const MultisigFactorEntry& e : entries) {
        v.push_back(e.position);
        for (int i = 0; i < 4; ++i) v.push_back(static_cast<unsigned char>(e.single_factor.size() >> (8 * i)));
        v.insert(v.end(), e.single_factor.begin(), e.single_factor.end());
    }
    return v;
}

bool MultisigFactorRecords(std::span<const unsigned char> factor,
                           std::vector<std::pair<uint8_t, std::span<const unsigned char>>>& records)
{
    records.clear();
    std::span<const unsigned char> rest{factor};
    size_t version, family, count;
    if (!TakeLen(rest, 1, version) || version != MULTISIG_FACTOR_VERSION) return false;
    if (!TakeLen(rest, 1, family) || !IsMultisigFamily(static_cast<uint8_t>(family))) return false;
    if (!TakeLen(rest, 1, count) || count == 0 || count > MULTISIG_MAX_KEYS) return false;
    for (size_t i = 0; i < count; ++i) {
        size_t position, entry_len, record_len;
        std::span<const unsigned char> body, record;
        if (!TakeLen(rest, 1, position) || !TakeLen(rest, 4, entry_len) || !Take(rest, entry_len, body)) return false;
        if (!TakeLen(body, 1, record_len)) return false;
        if (record_len != RECORD_BYTES_PRIVATE && record_len != RECORD_BYTES_CHECKABLE) return false;
        if (!Take(body, record_len, record)) return false;
        records.emplace_back(static_cast<uint8_t>(position), record);
    }
    return rest.empty();
}

uint256 MultisigClaimCommitment(const std::vector<std::pair<uint8_t, std::span<const unsigned char>>>& records)
{
    HashWriter hw = TaggedHash("QSAVE/v1/registered-route/multisig-commitment");
    hw << static_cast<uint8_t>(records.size());
    for (const auto& [position, record] : records) {
        hw << position;
        // The commitment root of a record: its bytes 16 to 47 (record.h).
        if (record.size() >= 48) {
            hw << std::span<const unsigned char>{record.subspan(16, 32)};
        } else {
            hw << uint256{};
        }
    }
    return hw.GetSHA256();
}

bool RegistryAdmitsMultisig(const Registry& registry)
{
    for (const RegistryEntry& e : registry.entries) {
        if (std::find(e.source_profiles.begin(), e.source_profiles.end(), SOURCE_PROFILE_MULTISIG_SIGNER) != e.source_profiles.end()) return true;
    }
    return false;
}

MultisigVerdict VerifyMultisigFactor(const Registry& registry, const AnchorIndex& anchors, const CTransaction& tx,
                                     unsigned int input_index, const std::vector<CTxOut>& spent_outputs,
                                     const uint256& transaction_message, int spend_height,
                                     std::span<const unsigned char> factor)
{
    if (input_index >= tx.vin.size() || spent_outputs.size() != tx.vin.size()) return Absent(0, "no-such-input");
    const CScript& spk_script = spent_outputs[input_index].scriptPubKey;
    const std::span<const unsigned char> spent_script{spk_script.data(), spk_script.size()};

    // ---- Framing of the whole factor. Nothing is hashed until it is all read.
    std::span<const unsigned char> rest{factor};
    size_t version, family_sz, count;
    if (!TakeLen(rest, 1, version)) return Absent(0, "factor-truncated");
    if (version != MULTISIG_FACTOR_VERSION) return Absent(0, "factor-bad-version");
    if (!TakeLen(rest, 1, family_sz)) return Absent(0, "factor-truncated");
    const uint8_t family = static_cast<uint8_t>(family_sz);
    if (!IsMultisigFamily(family)) return Absent(0, "source-family-not-supported");
    if (!TakeLen(rest, 1, count)) return Absent(0, "factor-truncated");
    if (count == 0 || count > MULTISIG_MAX_KEYS) return Absent(0, "factor-bad-count");

    std::vector<ParsedEntry> entries(count);
    uint64_t cost64 = 0;
    for (size_t i = 0; i < count; ++i) {
        ParsedEntry& e = entries[i];
        size_t position, entry_len;
        std::span<const unsigned char> body;
        if (!TakeLen(rest, 1, position)) return Absent(0, "factor-truncated");
        e.position = static_cast<uint8_t>(position);
        if (!TakeLen(rest, 4, entry_len)) return Absent(0, "factor-truncated");
        if (!Take(rest, entry_len, body)) return Absent(0, "factor-truncated");

        size_t record_len, proof_len, pk_len, sig_len;
        if (!TakeLen(body, 1, record_len)) return Absent(0, "factor-truncated");
        if (record_len != RECORD_BYTES_PRIVATE && record_len != RECORD_BYTES_CHECKABLE) return Absent(0, "factor-bad-record-length");
        if (!Take(body, record_len, e.record)) return Absent(0, "factor-truncated");
        if (!CheckRecordStructure(e.record, registry, e.view)) return Absent(0, "record-structure");
        e.entry = registry.Find(e.view.authority_profile);
        if (e.entry == nullptr) return Absent(0, "record-structure");
        if (e.view.source_profile_id != SOURCE_PROFILE_MULTISIG_SIGNER) return Absent(0, "record-source-profile");
        if (e.view.format_id == 0x42) return Absent(0, "batch-record-not-supported");
        if (!Take(body, 32, e.blind)) return Absent(0, "factor-truncated");
        if (!TakeLen(body, 2, proof_len)) return Absent(0, "factor-truncated");
        if (proof_len == 0 || proof_len > MAX_SOURCE_PROOF_BYTES) return Absent(0, "factor-bad-source-proof-length");
        if (!Take(body, proof_len, e.proof)) return Absent(0, "factor-truncated");
        // ---- Step 1: stated lengths against the pinned parameter set.
        if (!TakeLen(body, 2, pk_len)) return Absent(0, "factor-truncated");
        if (pk_len != e.entry->public_key_bytes) return Absent(1, "public-key-length");
        if (!Take(body, pk_len, e.public_key)) return Absent(0, "factor-truncated");
        if (!TakeLen(body, 4, sig_len)) return Absent(0, "factor-truncated");
        if (sig_len != e.entry->signature_bytes) return Absent(1, "signature-length");
        if (!Take(body, sig_len, e.signature)) return Absent(0, "factor-truncated");
        if (!body.empty()) return Absent(0, "factor-trailing-bytes");
        cost64 += e.entry->verify_cost;
    }
    if (!rest.empty()) return Absent(0, "factor-trailing-bytes");
    const uint32_t cost = cost64 > 0xffffffffULL ? 0xffffffffU : static_cast<uint32_t>(cost64);

    // ---- Step 2: the policy, which keys signed, the count and the order.
    MultisigSpendView view;
    const char* shape_reason = "";
    if (!ReadMultisigSatisfaction(family, tx.vin[input_index], spent_script, view, shape_reason)) return Absent(0, shape_reason, cost);
    if (count < view.policy.threshold) return Absent(2, "factor-count-below-threshold", cost);
    if (count > view.policy.threshold) return Absent(2, "factor-count-above-threshold", cost);
    for (size_t i = 0; i < count; ++i) {
        if (entries[i].position >= view.policy.keys.size()) return Absent(2, "factor-position-out-of-range", cost);
        // Ascending, so no position is counted twice.
        if (i > 0 && entries[i].position <= entries[i - 1].position) return Absent(2, "factor-position-order", cost);
    }
    std::vector<uint8_t> signers;
    if (!IdentifyMultisigSigners(tx, input_index, spent_outputs, view, signers)) return Absent(2, "classical-signature", cost);
    for (size_t i = 0; i < count; ++i) {
        // A Profile S signature counts only for a key whose ordinary signature is there.
        if (entries[i].position != signers[i]) return Absent(2, "factor-signer-not-classical-signer", cost);
    }

    const Hash32 claim_context_hash = recon::ComputeClaimContextHash(recon::ClaimContext{});
    for (const ParsedEntry& e : entries) {
        // ---- Step 3: the leaf, rebuilt by the node, is the record's commitment root.
        recon::HdLocator loc;
        if (!recon::ParseHdLocator(e.view.header_core, loc)) return Absent(3, "locator", cost);
        if (loc.revision != 0) return Absent(3, "superseding-record-not-supported", cost);
        if (loc.source_family != family) return Absent(3, "source-family-script-mismatch", cost);
        // The QD4 record format, as in the single-key steps: a checkable
        // record's address tag is the tag of the spent script.
        if (e.view.has_address_tag && ComputeAddressTag(e.view.network_id, spent_script) != e.view.address_tag) {
            return Absent(3, "address-tag-mismatch", cost);
        }
        const Hash32 authority_hash = recon::ComputeAuthorityHash(e.view.authority_profile, e.public_key);
        const Hash32 asset_hash = MultisigSignerAssetHash(e.view.network_id, family, loc.account, loc.change, loc.item_index,
                                                          spent_script, e.position, view.policy.script);
        const Hash32 source_proof_hash = MultisigSourceProofHash(e.proof);
        Hash32 leaf_hash;
        {
            std::vector<unsigned char> body(e.view.header_core.begin(), e.view.header_core.end());
            body.insert(body.end(), 4, 0); // uint32_be(leaf_index) = 0: a single record
            for (const Hash32* h : std::initializer_list<const Hash32*>{&asset_hash, &authority_hash, &claim_context_hash, &source_proof_hash}) {
                body.insert(body.end(), h->begin(), h->end());
            }
            const Hash32 leaf_body_hash = recon::TaggedHash("QD4/v1/leaf-body", body);
            std::vector<unsigned char> leaf(e.blind.begin(), e.blind.end());
            leaf.insert(leaf.end(), leaf_body_hash.begin(), leaf_body_hash.end());
            leaf_hash = recon::TaggedHash("QD4/v1/leaf", leaf);
        }
        if (!std::equal(leaf_hash.begin(), leaf_hash.end(), e.view.commitment_root.begin())) return Absent(3, "commitment-does-not-open", cost);

        // ---- Step 4: the signer's source proof, under the classical key at the stated position.
        const Hash32 registration_message = recon::ComputeRegistrationMessage(e.view.header_core, 0, asset_hash, authority_hash, claim_context_hash);
        if (!VerifyMultisigSignerProof(family, spent_script, view.policy.script, view.policy.keys[e.position], registration_message, e.proof)) {
            return Absent(4, "source-proof", cost);
        }

        // ---- Step 5: the anchor and the end of advance registration.
        const std::optional<Anchor> anchor = anchors.Get(RecordId(e.record));
        if (!anchor) return Absent(5, "record-not-anchored", cost);
        if (!registry.HeightWithinCutoff(anchor->height)) return Absent(5, "anchor-after-cutoff", cost);
        if (anchor->height >= spend_height) return Absent(5, "anchor-not-before-spend", cost);
    }
    // ---- Step 6: every Profile S signature, over the one transaction message.
    // Last, so that the expensive step runs only when everything else holds.
    for (const ParsedEntry& e : entries) {
        uint256 authorization_message;
        if (!AuthorizationMessage(*e.entry, transaction_message, authorization_message)) return Absent(6, "message-layout", cost);
        if (!VerifyFactorSignature(*e.entry, e.public_key, authorization_message, e.signature)) return Absent(6, "signature", cost);
    }

    MultisigVerdict ok;
    ok.status = FactorStatus::PRESENT;
    ok.cost = cost;
    ok.signers = std::move(signers);
    return ok;
}

MultisigVerdict CheckMultisigInput(const Registry& registry, const AnchorIndex& anchors, const FactorCarrier& carrier,
                                   const CTransaction& tx, unsigned int input_index,
                                   const std::vector<CTxOut>& spent_outputs, const uint256& transaction_message,
                                   int spend_height, int enforcement_height)
{
    if (spend_height < enforcement_height) {
        MultisigVerdict v;
        v.status = FactorStatus::RULE_NOT_ACTIVE;
        v.reason = "below-enforcement-height";
        return v;
    }
    if (input_index >= tx.vin.size()) return Absent(0, "no-such-input");
    const std::optional<std::vector<unsigned char>> factor = carrier.FactorBytes(tx, input_index);
    if (!factor) return Absent(0, "no-factor-carried");
    return VerifyMultisigFactor(registry, anchors, tx, input_index, spent_outputs, transaction_message, spend_height, *factor);
}

} // namespace QSAVE::registered
