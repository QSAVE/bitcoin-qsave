// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/qsave/qd5_profile_s.h>

#include <consensus/qsave/registered/bip322.h>
#include <consensus/qsave/registered/spend_verifier.h>
#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <consensus/qsave/seedproof/statement.h>
#include <crypto/hkdf_sha512.h>
#include <crypto/hmac_sha256.h>
#include <hash.h>
#include <key.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <streams.h>
#include <support/cleanse.h>

#include <cstring>
#include <string_view>

namespace wallet::qsave::qd5 {

namespace {

namespace recon = QSAVE::seedproof::qd4recon;

std::span<const unsigned char> Utf8(std::string_view s)
{
    return {reinterpret_cast<const unsigned char*>(s.data()), s.size()};
}

//! HKDF-Expand-SHA512(PRK = qd4_root, info = UTF8(label) || leaf_context, L = 32), as in the QD4 record format.
void ExpandLeafSecret(const unsigned char qd4_root[64], std::string_view label, const Hash32& leaf_context, Hash32& out)
{
    std::vector<unsigned char> info(label.begin(), label.end());
    info.insert(info.end(), leaf_context.begin(), leaf_context.end());
    HkdfSha512Expand({qd4_root, 64}, info, out);
}

CScript P2PKHScriptCode(const CKeyID& id)
{
    return CScript() << OP_DUP << OP_HASH160 << ToByteVector(id) << OP_EQUALVERIFY << OP_CHECKSIG;
}

using QSAVE::registered::Bip322ToSign;
using QSAVE::registered::Bip322ToSpend;

bool IsP2WPKH(std::span<const unsigned char> spk) { return QSAVE::registered::IsP2WPKHScript(spk); }

} // namespace

bool DeriveProfileSKey(slhdsa::ParamSet ps, uint8_t authority_profile,
                       std::span<const unsigned char> authority_secret, ProfileSKey& out)
{
    const slhdsa::Params* p = slhdsa::GetParams(ps);
    if (p == nullptr || authority_secret.size() != 32) return false;
    const uint32_t n = p->n;
    unsigned char prk[HKDF_SHA512_PRK_BYTES];
    HkdfSha512Extract(Utf8(KEYGEN_SALT), authority_secret, prk);
    unsigned char keygen_seed[3 * slhdsa::MAX_N];
    const unsigned char info[1] = {authority_profile};
    bool ok = HkdfSha512Expand(prk, info, {keygen_seed, 3 * static_cast<size_t>(n)});
    ok = ok && slhdsa::KeyGenInternal(ps, {keygen_seed, n}, {keygen_seed + n, n}, {keygen_seed + 2 * n, n}, out.sk, out.pk);
    memory_cleanse(prk, sizeof(prk));
    memory_cleanse(keygen_seed, sizeof(keygen_seed));
    return ok;
}

Hash32 AuthorizationMessage(std::span<const unsigned char> factor_id, uint64_t factor_version,
                            std::span<const unsigned char> pq2f_transaction_message)
{
    recon::CborMap m;
    m.AddUintKeyBytes(0, factor_id);
    m.AddUintKeyUint(1, factor_version);
    m.AddUintKeyBytes(2, pq2f_transaction_message);
    return recon::TaggedHash("QD4/v1/authorization", m.Finalize());
}

bool SignAuthorization(slhdsa::ParamSet ps, std::span<const unsigned char> sk, const Hash32& authorization_message,
                       std::span<const unsigned char> addrnd, std::vector<unsigned char>& sig)
{
    return slhdsa::Sign(ps, sk, authorization_message, /*ctx=*/{}, addrnd, sig);
}

bool SignBip322Full(uint8_t source_family, const unsigned char private_key[32], std::span<const unsigned char> script_pub_key,
                    std::span<const unsigned char> message, std::span<const unsigned char> bip340_aux,
                    std::vector<unsigned char>& full_signature)
{
    using QSAVE::seedproof::SourceFamily;
    full_signature.clear();
    if (source_family > 0x03 || !QSAVE::registered::ScriptMatchesFamily(source_family, script_pub_key)) return false;
    // The key must give exactly this script under the family's rule.
    const auto derived = QSAVE::seedproof::ScriptPubKeyForPrivate(static_cast<SourceFamily>(source_family), private_key);
    if (!derived || derived->size() != script_pub_key.size() || !std::equal(derived->begin(), derived->end(), script_pub_key.begin())) return false;
    CKey key;
    key.Set(private_key, private_key + 32, /*fCompressedIn=*/true);
    if (!key.IsValid()) return false;
    const CPubKey pub = key.GetPubKey();
    const CKeyID id = pub.GetID();

    const CMutableTransaction to_spend = Bip322ToSpend(script_pub_key, message);
    CMutableTransaction to_sign = Bip322ToSign(to_spend);
    const auto ecdsa = [&](const CScript& script_code, SigVersion sigversion, std::vector<unsigned char>& sig) {
        const uint256 sighash = SignatureHash(script_code, to_sign, 0, SIGHASH_ALL, /*amount=*/0, sigversion);
        if (!key.Sign(sighash, sig, /*grind=*/false)) return false; // plain RFC 6979, low-S
        sig.push_back(static_cast<unsigned char>(SIGHASH_ALL));
        return true;
    };
    std::vector<unsigned char> sig;
    switch (source_family) {
    case 0x00: { // P2PKH: the signature and the key in the scriptSig
        if (!ecdsa(CScript(script_pub_key.begin(), script_pub_key.end()), SigVersion::BASE, sig)) return false;
        to_sign.vin[0].scriptSig = CScript() << sig << ToByteVector(pub);
        break;
    }
    case 0x01: { // P2SH-P2WPKH: the P2WPKH program in the scriptSig, the rest in the witness
        const CScript program = CScript() << OP_0 << ToByteVector(id);
        to_sign.vin[0].scriptSig = CScript() << std::vector<unsigned char>(program.begin(), program.end());
        if (!ecdsa(P2PKHScriptCode(id), SigVersion::WITNESS_V0, sig)) return false;
        to_sign.vin[0].scriptWitness.stack = {sig, ToByteVector(pub)};
        break;
    }
    case 0x02: // P2WPKH
        if (!ecdsa(P2PKHScriptCode(id), SigVersion::WITNESS_V0, sig)) return false;
        to_sign.vin[0].scriptWitness.stack = {sig, ToByteVector(pub)};
        break;
    case 0x03: { // P2TR, BIP86 key path, SIGHASH_DEFAULT
        if (bip340_aux.size() != 32) return false;
        PrecomputedTransactionData txdata;
        txdata.Init(to_sign, std::vector<CTxOut>{to_spend.vout[0]}, /*force=*/true);
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = false;
        uint256 sighash;
        if (!SignatureHashSchnorr(sighash, execdata, to_sign, 0, SIGHASH_DEFAULT, SigVersion::TAPROOT, txdata, MissingDataBehavior::FAIL)) return false;
        const uint256 no_script_tree; // null: tweak by the internal key alone (BIP86)
        const uint256 aux{bip340_aux};
        sig.resize(64);
        if (!key.SignSchnorr(sighash, sig, &no_script_tree, aux)) return false;
        to_sign.vin[0].scriptWitness.stack = {sig};
        break;
    }
    default:
        return false;
    }

    DataStream ss;
    ss << TX_WITH_WITNESS(to_sign);
    full_signature.assign(UCharCast(ss.data()), UCharCast(ss.data()) + ss.size());
    // Never hand out a proof the consensus verifier would refuse.
    if (!QSAVE::registered::VerifyBip322Full(source_family, script_pub_key, message, full_signature)) {
        full_signature.clear();
        return false;
    }
    return true;
}

bool SignBip322FullP2WPKH(const unsigned char private_key[32], std::span<const unsigned char> script_pub_key,
                          std::span<const unsigned char> message, std::vector<unsigned char>& full_signature)
{
    return SignBip322Full(0x02, private_key, script_pub_key, message, {}, full_signature);
}

bool VerifyBip322FullP2WPKH(std::span<const unsigned char> script_pub_key, std::span<const unsigned char> message,
                            std::span<const unsigned char> full_signature)
{
    // One verifier: the consensus one.
    return QSAVE::registered::VerifyBip322FullP2WPKH(script_pub_key, message, full_signature);
}

namespace {

//! The record for a header and a commitment root: scan tag, checksum and, for
//! format 0x43, the address tag (the QD4 record format).
void FinishRecord(std::span<const unsigned char> wallet_seed, std::span<const unsigned char, 16> header_core, const Hash32& commitment_root,
                  std::span<const unsigned char> script_pub_key_for_tag, std::array<unsigned char, 16>& scan_tag,
                  std::array<unsigned char, 4>& checksum, std::vector<unsigned char>& record)
{
    unsigned char qd4_root[HKDF_SHA512_PRK_BYTES];
    HkdfSha512Extract(Utf8("QD4/v1/root"), wallet_seed, qd4_root);
    Hash32 scan_key;
    HkdfSha512Expand(qd4_root, Utf8("QD4/v1/scan-key"), scan_key);
    memory_cleanse(qd4_root, sizeof(qd4_root));
    record.assign(header_core.begin(), header_core.end());
    record.insert(record.end(), commitment_root.begin(), commitment_root.end());
    {
        unsigned char mac[CHMAC_SHA256::OUTPUT_SIZE];
        const std::string_view label = "QD4/v1/scan";
        CHMAC_SHA256 h{scan_key.data(), scan_key.size()};
        h.Write(reinterpret_cast<const unsigned char*>(label.data()), label.size()).Write(record.data(), 48).Finalize(mac);
        std::memcpy(scan_tag.data(), mac, 16);
        memory_cleanse(&h, sizeof(h));
        memory_cleanse(scan_key.data(), scan_key.size());
    }
    record.insert(record.end(), scan_tag.begin(), scan_tag.end());
    {
        const Hash32 c = recon::TaggedHash("QD4/v1/checksum", record); // bytes 0..63
        std::memcpy(checksum.data(), c.data(), 4);
    }
    record.insert(record.end(), checksum.begin(), checksum.end());
    if (header_core[4] == 0x43) {
        std::vector<unsigned char> pre{header_core[5]};
        pre.insert(pre.end(), script_pub_key_for_tag.begin(), script_pub_key_for_tag.end());
        const Hash32 t = recon::TaggedHash("QD4/v1/address-tag", pre);
        record.insert(record.end(), t.begin(), t.begin() + 12);
    }
}

//! One leaf: everything of a registration up to and including the leaf hash.
//! For a single record `leaf_index` is 0 and the address index is the locator's
//! item index. For a batch record (format 0x42) the locator's item index is the
//! batch index and the leaf protects address index item_index * 64 + leaf_index.
bool BuildLeaf(std::span<const unsigned char> wallet_seed, const RegistrationRequest& req, uint32_t leaf_index, Registration& out)
{
    using QSAVE::seedproof::Bip32Node;
    using QSAVE::seedproof::PathElement;

    if (slhdsa::GetParams(req.param_set) == nullptr) return false;
    const bool batch = req.format_id == 0x42;
    if (req.format_id != 0x41 && req.format_id != 0x43 && !batch) return false;
    if (leaf_index >= (batch ? QSAVE::registered::BATCH_LEAVES : 1U)) return false;
    // A batch index at or above 2^25 would give an address index that is not a
    // BIP32 non-hardened index.
    if (batch && req.address_index >= QSAVE::registered::BATCH_ITEM_INDEX_LIMIT) return false;
    const uint64_t address_index = batch ? uint64_t{req.address_index} * QSAVE::registered::BATCH_LEAVES + leaf_index : uint64_t{req.address_index};
    if (address_index > 0x7fffffffULL) return false;
    if (req.network_id > 3) return false;
    if (req.source_family > 0x03) return false;                       // the four single-key families of the QD4 record format
    if (req.change > 1 || req.address_index > 0x7fffffffU) return false;
    if (req.revision != 0) return false;                               // supersession: not built
    if (wallet_seed.size() < 16) return false;

    // The QD4 record format: header_core = magic || version || format || network ||
    // authority_profile || source_profile_id || locator.
    const uint64_t locator = (uint64_t{req.source_family} << 56) | (uint64_t{req.account} << 40) |
                             (uint64_t{req.change} << 39) | (uint64_t{req.address_index} << 8) | uint64_t{req.revision};
    out.header_core = {'Q', 'D', '4', 0x01, req.format_id, req.network_id, req.authority_profile, 0x01, 0, 0, 0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 8; ++i) out.header_core[8 + i] = static_cast<unsigned char>(locator >> (56 - 8 * i));

    // The Bitcoin key and script the locator names (the QD4 record format).
    std::vector<uint32_t> raw_path;
    if (!recon::HeaderCoreToBip32Path(out.header_core, raw_path) || raw_path.empty()) return false;
    raw_path.back() = static_cast<uint32_t>(address_index); // for a batch leaf: not the batch index
    std::vector<PathElement> path;
    for (uint32_t e : raw_path) path.push_back(PathElement{e & 0x7fffffffU, (e & 0x80000000U) != 0});
    Bip32Node node;
    if (!QSAVE::seedproof::DeriveBip32Path(wallet_seed, path, node)) return false;
    const auto spk = QSAVE::seedproof::ScriptPubKeyForPrivate(static_cast<QSAVE::seedproof::SourceFamily>(req.source_family), node.private_key);
    if (!spk) {
        memory_cleanse(&node, sizeof(node));
        return false;
    }
    out.script_pub_key = *spk;

    recon::AssetDescriptor ad;
    ad.network_id = req.network_id;
    ad.source_family = req.source_family;
    ad.account = req.account;
    ad.change = req.change;
    ad.address_index = address_index;
    ad.script_pub_key = out.script_pub_key;
    ad.scope = 0;
    out.asset_descriptor_cbor = recon::EncodeAssetDescriptor(ad);
    out.asset_hash = recon::ComputeAssetHash(ad);
    out.leaf_context = recon::ComputeLeafContext(out.header_core, leaf_index, out.asset_hash);

    // The root and the leaf secrets of the QD4 record format.
    unsigned char qd4_root[HKDF_SHA512_PRK_BYTES];
    HkdfSha512Extract(Utf8("QD4/v1/root"), wallet_seed, qd4_root);
    ExpandLeafSecret(qd4_root, "QD4/v1/authority-secret", out.leaf_context, out.authority_secret);
    ExpandLeafSecret(qd4_root, "QD4/v1/commitment-blind", out.leaf_context, out.commitment_blind);
    // The QD4 record format: the BIP340 auxiliary input is TH("QD4/v1/bip340-aux", source_aux).
    Hash32 source_aux;
    ExpandLeafSecret(qd4_root, "QD4/v1/source-proof-aux", out.leaf_context, source_aux);
    const Hash32 bip340_aux = recon::TaggedHash("QD4/v1/bip340-aux", source_aux);
    memory_cleanse(source_aux.data(), source_aux.size());
    memory_cleanse(qd4_root, sizeof(qd4_root));

    // The QD5 signature-authority profile: the authority commitment is the SLH-DSA public key.
    bool ok = DeriveProfileSKey(req.param_set, req.authority_profile, out.authority_secret, out.key);

    // The registration message of the QD4 record format.
    out.authority_hash = recon::ComputeAuthorityHash(req.authority_profile, out.key.pk);
    recon::ClaimContext cc; // purpose 3, action 0 (register), empty predecessor, "QD4-HD-V1"
    out.claim_context_hash = recon::ComputeClaimContextHash(cc);
    out.registration_message = recon::ComputeRegistrationMessage(out.header_core, leaf_index, out.asset_hash, out.authority_hash, out.claim_context_hash);

    // The QD4 record format: the source-control proof, {0: 1, 1: bip322_full_signature}.
    ok = ok && SignBip322Full(req.source_family, node.private_key, out.script_pub_key, out.registration_message, bip340_aux, out.bip322_full_signature);
    memory_cleanse(&node, sizeof(node));
    if (!ok) return false;
    {
        recon::CborMap m;
        m.AddUintKeyUint(0, 1);
        m.AddUintKeyBytes(1, out.bip322_full_signature);
        out.source_control_proof_cbor = m.Finalize();
    }

    // The leaf of the QD4 record format.
    out.source_control_proof_hash = recon::TaggedHash("QD4/v1/source-control-proof", out.source_control_proof_cbor);
    {
        std::vector<unsigned char> body(out.header_core.begin(), out.header_core.end());
        const unsigned char leaf_index_be[4] = {0, 0, 0, static_cast<unsigned char>(leaf_index)}; // below 64
        body.insert(body.end(), leaf_index_be, leaf_index_be + 4);
        for (const Hash32* h : {&out.asset_hash, &out.authority_hash, &out.claim_context_hash, &out.source_control_proof_hash}) {
            body.insert(body.end(), h->begin(), h->end());
        }
        out.leaf_body_hash = recon::TaggedHash("QD4/v1/leaf-body", body);
        std::vector<unsigned char> leaf(out.commitment_blind.begin(), out.commitment_blind.end());
        leaf.insert(leaf.end(), out.leaf_body_hash.begin(), out.leaf_body_hash.end());
        out.leaf_hash = recon::TaggedHash("QD4/v1/leaf", leaf);
    }

    out.scan_tag = {};
    out.checksum = {};
    out.record.clear();
    return true;
}

} // namespace

void FinishRecordForRoot(std::span<const unsigned char> wallet_seed, std::span<const unsigned char, 16> header_core, const Hash32& commitment_root,
                         std::span<const unsigned char> script_pub_key_for_tag, std::array<unsigned char, 16>& scan_tag,
                         std::array<unsigned char, 4>& checksum, std::vector<unsigned char>& record)
{
    FinishRecord(wallet_seed, header_core, commitment_root, script_pub_key_for_tag, scan_tag, checksum, record);
}

bool BuildRegistration(std::span<const unsigned char> wallet_seed, const RegistrationRequest& req, Registration& out)
{
    if (req.format_id != 0x41 && req.format_id != 0x43) return false; // a batch record is built by BuildBatchRegistration
    if (!BuildLeaf(wallet_seed, req, /*leaf_index=*/0, out)) return false;
    // The QD4 record format: the record. For a single record the commitment root is the leaf.
    FinishRecord(wallet_seed, out.header_core, out.leaf_hash, out.script_pub_key, out.scan_tag, out.checksum, out.record);
    return true;
}

bool BuildBatchRegistration(std::span<const unsigned char> wallet_seed, const RegistrationRequest& req, BatchRegistration& out)
{
    using QSAVE::registered::BATCH_LEAVES;
    out = BatchRegistration{};
    if (req.format_id != 0x42) return false;
    out.leaves.resize(BATCH_LEAVES);
    for (uint32_t i = 0; i < BATCH_LEAVES; ++i) {
        if (!BuildLeaf(wallet_seed, req, i, out.leaves[i])) {
            out = BatchRegistration{};
            return false;
        }
    }
    out.header_core = out.leaves[0].header_core;
    // The QD4 record format: a complete tree over the 64 leaves in index order.
    out.levels.clear();
    out.levels.emplace_back();
    for (const Registration& leaf : out.leaves) out.levels[0].push_back(leaf.leaf_hash);
    while (out.levels.back().size() > 1) {
        const std::vector<Hash32>& below = out.levels.back();
        std::vector<Hash32> above;
        for (size_t i = 0; i < below.size(); i += 2) {
            unsigned char pair[64];
            std::memcpy(pair, below[i].data(), 32);
            std::memcpy(pair + 32, below[i + 1].data(), 32);
            above.push_back(recon::TaggedHash("QD4/v1/merkle-node", pair));
        }
        out.levels.push_back(std::move(above));
    }
    out.commitment_root = out.levels.back()[0];
    FinishRecord(wallet_seed, out.header_core, out.commitment_root, {}, out.scan_tag, out.checksum, out.record);
    return true;
}

std::vector<unsigned char> BatchRegistration::MerklePath(uint32_t leaf_index) const
{
    std::vector<unsigned char> path;
    if (leaf_index >= QSAVE::registered::BATCH_LEAVES || levels.size() != QSAVE::registered::BATCH_PATH_STEPS + 1) return path;
    size_t i = leaf_index;
    for (size_t level = 0; level < QSAVE::registered::BATCH_PATH_STEPS; ++level) {
        const Hash32& sibling = levels[level][i ^ 1];
        path.insert(path.end(), sibling.begin(), sibling.end());
        i >>= 1;
    }
    return path;
}

} // namespace wallet::qsave::qd5
