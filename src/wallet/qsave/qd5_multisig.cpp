// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/qsave/qd5_multisig.h>

#include <consensus/qsave/registered/multisig_factor.h>
#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <consensus/qsave/seedproof/statement.h>
#include <crypto/hkdf_sha512.h>
#include <key.h>
#include <support/cleanse.h>

#include <cstring>
#include <string_view>

namespace wallet::qsave::qd5 {

namespace {

namespace recon = QSAVE::seedproof::qd4recon;
namespace reg = QSAVE::registered;

std::span<const unsigned char> Utf8(std::string_view s)
{
    return {reinterpret_cast<const unsigned char*>(s.data()), s.size()};
}

void ExpandSecret(const unsigned char qd4_root[64], std::string_view label, const Hash32& context, Hash32& out)
{
    std::vector<unsigned char> info(label.begin(), label.end());
    info.insert(info.end(), context.begin(), context.end());
    HkdfSha512Expand({qd4_root, 64}, info, out);
}

bool DeriveAt(std::span<const unsigned char> wallet_seed, uint8_t network_id, uint32_t script_type, uint16_t account,
              uint8_t change, uint32_t address_index, SignerKey& out)
{
    using QSAVE::seedproof::Bip32Node;
    using QSAVE::seedproof::PathElement;
    if (network_id > 3 || change > 1 || address_index > 0x7fffffffU || wallet_seed.size() < 16) return false;
    const std::vector<PathElement> path{
        PathElement{48, true}, PathElement{network_id == 0 ? 0U : 1U, true}, PathElement{account, true},
        PathElement{script_type, true}, PathElement{change, false}, PathElement{address_index, false}};
    Bip32Node node;
    if (!QSAVE::seedproof::DeriveBip32Path(wallet_seed, path, node)) return false;
    std::memcpy(out.private_key.data(), node.private_key, 32);
    const bool ok = QSAVE::seedproof::CompressedPubKey(node.private_key, out.public_key.data());
    memory_cleanse(&node, sizeof(node));
    return ok;
}

} // namespace

bool DeriveSignerKey(std::span<const unsigned char> wallet_seed, uint8_t network_id, uint8_t family, uint16_t account,
                     uint8_t change, uint32_t address_index, SignerKey& out)
{
    if (family != reg::FAMILY_BARE_MULTISIG && family != reg::FAMILY_P2SH_MULTISIG && family != reg::FAMILY_P2WSH_MULTISIG) return false;
    return DeriveAt(wallet_seed, network_id, uint32_t{family} - reg::FAMILY_BARE_MULTISIG, account, change, address_index, out);
}

bool BuildMultisigSignerRegistration(std::span<const unsigned char> wallet_seed, const MultisigSignerRequest& req,
                                     std::span<const unsigned char> policy_script, Registration& out)
{
    if (slhdsa::GetParams(req.param_set) == nullptr) return false;
    if (req.format_id != 0x41 && req.format_id != 0x43) return false;
    reg::MultisigPolicy policy;
    if (!reg::ParseMultisigPolicyScript(policy_script, policy)) return false;
    if (req.position >= policy.keys.size()) return false;
    SignerKey signer;
    if (!DeriveSignerKey(wallet_seed, req.network_id, req.family, req.account, req.change, req.address_index, signer)) return false;
    // The seed must hold the key at the stated position.
    const std::vector<unsigned char>& want = policy.keys[req.position];
    if (want.size() != signer.public_key.size() || !std::equal(want.begin(), want.end(), signer.public_key.begin())) {
        memory_cleanse(signer.private_key.data(), signer.private_key.size());
        return false;
    }

    const uint64_t locator = (uint64_t{req.family} << 56) | (uint64_t{req.account} << 40) |
                             (uint64_t{req.change} << 39) | (uint64_t{req.address_index} << 8);
    out.header_core = {'Q', 'D', '4', 0x01, req.format_id, req.network_id, req.authority_profile,
                       reg::SOURCE_PROFILE_MULTISIG_SIGNER, 0, 0, 0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 8; ++i) out.header_core[8 + i] = static_cast<unsigned char>(locator >> (56 - 8 * i));

    out.script_pub_key = reg::MultisigScriptPubKey(req.family, policy_script);
    out.asset_descriptor_cbor.clear();
    out.asset_hash = reg::MultisigSignerAssetHash(req.network_id, req.family, req.account, req.change, req.address_index,
                                                  out.script_pub_key, req.position, policy_script);
    out.leaf_context = recon::ComputeLeafContext(out.header_core, 0, out.asset_hash);

    unsigned char qd4_root[HKDF_SHA512_PRK_BYTES];
    HkdfSha512Extract(Utf8("QD4/v1/root"), wallet_seed, qd4_root);
    ExpandSecret(qd4_root, "QD4/v1/authority-secret", out.leaf_context, out.authority_secret);
    ExpandSecret(qd4_root, "QD4/v1/commitment-blind", out.leaf_context, out.commitment_blind);
    memory_cleanse(qd4_root, sizeof(qd4_root));

    bool ok = DeriveProfileSKey(req.param_set, req.authority_profile, out.authority_secret, out.key);
    out.authority_hash = recon::ComputeAuthorityHash(req.authority_profile, out.key.pk);
    out.claim_context_hash = recon::ComputeClaimContextHash(recon::ClaimContext{});
    out.registration_message = recon::ComputeRegistrationMessage(out.header_core, 0, out.asset_hash, out.authority_hash, out.claim_context_hash);

    // The signer proof: one ECDSA signature (RFC 6979, low-S, no grinding) and SIGHASH_ALL.
    uint256 sighash;
    ok = ok && reg::MultisigSignerProofSighash(req.family, out.script_pub_key, policy_script, out.registration_message, sighash);
    CKey key;
    key.Set(signer.private_key.begin(), signer.private_key.end(), /*fCompressedIn=*/true);
    memory_cleanse(signer.private_key.data(), signer.private_key.size());
    std::vector<unsigned char> sig;
    ok = ok && key.IsValid() && key.Sign(sighash, sig, /*grind=*/false);
    if (!ok) return false;
    sig.push_back(0x01);
    out.bip322_full_signature = sig;
    out.source_control_proof_cbor.clear();
    out.source_control_proof_hash = reg::MultisigSourceProofHash(sig);
    {
        std::vector<unsigned char> body(out.header_core.begin(), out.header_core.end());
        body.insert(body.end(), 4, 0);
        for (const Hash32* h : {&out.asset_hash, &out.authority_hash, &out.claim_context_hash, &out.source_control_proof_hash}) {
            body.insert(body.end(), h->begin(), h->end());
        }
        out.leaf_body_hash = recon::TaggedHash("QD4/v1/leaf-body", body);
        std::vector<unsigned char> leaf(out.commitment_blind.begin(), out.commitment_blind.end());
        leaf.insert(leaf.end(), out.leaf_body_hash.begin(), out.leaf_body_hash.end());
        out.leaf_hash = recon::TaggedHash("QD4/v1/leaf", leaf);
    }
    FinishRecordForRoot(wallet_seed, out.header_core, out.leaf_hash, out.script_pub_key, out.scan_tag, out.checksum, out.record);
    return true;
}

bool DerivePoolHolderKey(std::span<const unsigned char> wallet_seed, slhdsa::ParamSet param_set, uint8_t authority_profile,
                         uint8_t network_id, uint8_t role, uint16_t account, uint32_t index, PoolHolderKey& out)
{
    if (role > 1) return false;
    if (!DeriveAt(wallet_seed, network_id, /*script_type=*/2, account, /*change=*/0, index, out.classical)) return false;
    std::vector<unsigned char> pre{network_id, role};
    pre.insert(pre.end(), out.classical.public_key.begin(), out.classical.public_key.end());
    const Hash32 context = recon::TaggedHash("QSAVE/pool/holder-context/v1", pre);
    unsigned char qd4_root[HKDF_SHA512_PRK_BYTES];
    HkdfSha512Extract(Utf8("QD4/v1/root"), wallet_seed, qd4_root);
    Hash32 authority_secret;
    ExpandSecret(qd4_root, "QD4/v1/authority-secret", context, authority_secret);
    memory_cleanse(qd4_root, sizeof(qd4_root));
    const bool ok = DeriveProfileSKey(param_set, authority_profile, authority_secret, out.pq);
    memory_cleanse(authority_secret.data(), authority_secret.size());
    if (!ok) return false;
    out.pq_key_hash = recon::ComputeAuthorityHash(authority_profile, out.pq.pk);
    return true;
}

} // namespace wallet::qsave::qd5
