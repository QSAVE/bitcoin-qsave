// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE QD4 recovery proof — NATIVE record-layer reconstruction
// primitives. See qd4_reconstruct.h for the construction
// and the deterministic-CBOR rules. This is the exact native value
// the wallet and any later in-circuit gadget reproduce; it is standalone and
// touches no AIR.

#include <consensus/qsave/seedproof/qd4_reconstruct.h>

#include <crypto/sha256.h>

#include <algorithm>
#include <cstring>

namespace QSAVE::seedproof::qd4recon {

namespace {

//! SHA-256 via libbitcoin_crypto (the same ground truth leaf_binding.cpp uses).
std::array<unsigned char, 32> Sha256(std::span<const unsigned char> data)
{
    std::array<unsigned char, 32> out{};
    CSHA256().Write(data.data(), data.size()).Finalize(out.data());
    return out;
}

//! Append uint32 big-endian.
void AppendU32Be(std::vector<unsigned char>& out, uint32_t v)
{
    out.push_back(static_cast<unsigned char>((v >> 24) & 0xFF));
    out.push_back(static_cast<unsigned char>((v >> 16) & 0xFF));
    out.push_back(static_cast<unsigned char>((v >> 8) & 0xFF));
    out.push_back(static_cast<unsigned char>(v & 0xFF));
}

//! TH over an already-assembled preimage `x`.
std::array<unsigned char, 32> TaggedHashBytes(std::string_view tag,
                                              std::span<const unsigned char> x)
{
    // t = SHA256(UTF8(tag)); TH = SHA256(t || t || x).
    const std::array<unsigned char, 32> t =
        Sha256(std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(tag.data()),
                                              tag.size()));
    CSHA256 h;
    h.Write(t.data(), t.size());
    h.Write(t.data(), t.size());
    h.Write(x.data(), x.size());
    std::array<unsigned char, 32> out{};
    h.Finalize(out.data());
    return out;
}

} // namespace

// ========================= Tagged hash =========================

std::array<unsigned char, 32> TaggedHash(std::string_view tag, std::span<const unsigned char> x)
{
    return TaggedHashBytes(tag, x);
}

// ==================== Deterministic CBOR (RFC 8949) ======================

void CborAppendHead(std::vector<unsigned char>& out, unsigned major, uint64_t arg)
{
    const auto mt = static_cast<unsigned char>((major & 0x7) << 5);
    if (arg < 24) {
        out.push_back(static_cast<unsigned char>(mt | static_cast<unsigned char>(arg)));
    } else if (arg <= 0xFF) {
        out.push_back(static_cast<unsigned char>(mt | 24));
        out.push_back(static_cast<unsigned char>(arg));
    } else if (arg <= 0xFFFF) {
        out.push_back(static_cast<unsigned char>(mt | 25));
        out.push_back(static_cast<unsigned char>((arg >> 8) & 0xFF));
        out.push_back(static_cast<unsigned char>(arg & 0xFF));
    } else if (arg <= 0xFFFFFFFFULL) {
        out.push_back(static_cast<unsigned char>(mt | 26));
        for (int s = 24; s >= 0; s -= 8) out.push_back(static_cast<unsigned char>((arg >> s) & 0xFF));
    } else {
        out.push_back(static_cast<unsigned char>(mt | 27));
        for (int s = 56; s >= 0; s -= 8) out.push_back(static_cast<unsigned char>((arg >> s) & 0xFF));
    }
}

void CborAppendUint(std::vector<unsigned char>& out, uint64_t value)
{
    CborAppendHead(out, 0, value);
}

void CborAppendText(std::vector<unsigned char>& out, std::string_view s)
{
    CborAppendHead(out, 3, s.size());
    out.insert(out.end(), s.begin(), s.end());
}

void CborAppendBytes(std::vector<unsigned char>& out, std::span<const unsigned char> b)
{
    CborAppendHead(out, 2, b.size());
    out.insert(out.end(), b.begin(), b.end());
}

void CborMap::AddUintKeyUint(uint64_t key, uint64_t value)
{
    std::vector<unsigned char> k;
    std::vector<unsigned char> v;
    CborAppendUint(k, key);
    CborAppendUint(v, value);
    m_entries.emplace_back(std::move(k), std::move(v));
}

void CborMap::AddUintKeyText(uint64_t key, std::string_view value)
{
    std::vector<unsigned char> k;
    std::vector<unsigned char> v;
    CborAppendUint(k, key);
    CborAppendText(v, value);
    m_entries.emplace_back(std::move(k), std::move(v));
}

void CborMap::AddUintKeyBytes(uint64_t key, std::span<const unsigned char> value)
{
    std::vector<unsigned char> k;
    std::vector<unsigned char> v;
    CborAppendUint(k, key);
    CborAppendBytes(v, value);
    m_entries.emplace_back(std::move(k), std::move(v));
}

std::vector<unsigned char> CborMap::Finalize() const
{
    // RFC 8949 canonical map ordering: sort by the ENCODED key bytes,
    // lexicographically. A copy is sorted so Finalize() is const and repeatable.
    std::vector<const std::pair<std::vector<unsigned char>, std::vector<unsigned char>>*> order;
    order.reserve(m_entries.size());
    for (const auto& e : m_entries) order.push_back(&e);
    std::sort(order.begin(), order.end(), [](const auto* a, const auto* b) {
        return a->first < b->first; // std::vector<unsigned char> lexicographic compare
    });

    // FAIL-CLOSED: canonical CBOR forbids duplicate keys. After sorting, any
    // duplicate is adjacent; reject by returning an empty vector.
    for (size_t i = 1; i < order.size(); ++i) {
        if (order[i]->first == order[i - 1]->first) return {};
    }

    std::vector<unsigned char> out;
    CborAppendHead(out, 5, order.size());
    for (const auto* e : order) {
        out.insert(out.end(), e->first.begin(), e->first.end());
        out.insert(out.end(), e->second.begin(), e->second.end());
    }
    return out;
}

// ==================== Asset descriptor ===================

std::vector<unsigned char> EncodeAssetDescriptor(const AssetDescriptor& d)
{
    CborMap m;
    m.AddUintKeyText(0, d.chain);
    m.AddUintKeyUint(1, d.network_id);
    m.AddUintKeyUint(2, d.source_family);
    m.AddUintKeyUint(3, d.account);
    m.AddUintKeyUint(4, d.change);
    m.AddUintKeyUint(5, d.address_index);
    m.AddUintKeyBytes(6, d.script_pub_key);
    m.AddUintKeyUint(7, d.scope);
    return m.Finalize();
}

std::array<unsigned char, 32> ComputeAssetHash(const AssetDescriptor& d)
{
    const std::vector<unsigned char> cbor = EncodeAssetDescriptor(d);
    return TaggedHashBytes("QD4/v1/asset", cbor);
}

std::array<unsigned char, 32> ComputeLeafContext(std::span<const unsigned char> header_core,
                                                 uint32_t leaf_index,
                                                 std::span<const unsigned char> asset_hash)
{
    // Preimage is RAW bytes (NOT CBOR): header_core || uint32_be(leaf_index) || asset_hash.
    std::vector<unsigned char> pre;
    pre.reserve(header_core.size() + 4 + asset_hash.size());
    pre.insert(pre.end(), header_core.begin(), header_core.end());
    AppendU32Be(pre, leaf_index);
    pre.insert(pre.end(), asset_hash.begin(), asset_hash.end());
    return TaggedHashBytes("QD4/v1/leaf-context", pre);
}

// ======================== HD locator ======================

bool ParseHdLocator(std::span<const unsigned char> header_core, HdLocator& out)
{
    out = HdLocator{};
    if (header_core.size() < HEADER_CORE_SIZE) return false; // fail-closed: need bytes [8..15]

    // locator = header_core bytes [8..15], big-endian u64 (offset 8).
    uint64_t loc = 0;
    for (size_t i = 8; i < HEADER_CORE_SIZE; ++i) {
        loc = (loc << 8) | static_cast<uint64_t>(header_core[i]);
    }

    // Bit layout: 63-56 family | 55-40 account | 39 change | 38-8 index | 7-0 rev.
    out.source_family = static_cast<uint8_t>((loc >> 56) & 0xFFu);
    out.account       = static_cast<uint16_t>((loc >> 40) & 0xFFFFu);
    out.change        = static_cast<uint8_t>((loc >> 39) & 0x1u);
    out.item_index    = static_cast<uint32_t>((loc >> 8) & 0x7FFFFFFFu); // 31 bits
    out.revision      = static_cast<uint8_t>(loc & 0xFFu);
    return true;
}

namespace {
//! Source-family -> BIP44-style purpose. Returns false for reserved/unknown
//! families (0xff and any value > 3), which have no v1 standard path.
bool FamilyToPurpose(uint8_t family, uint32_t& purpose)
{
    switch (family) {
    case 0: purpose = 44; return true; // P2PKH
    case 1: purpose = 49; return true; // P2SH-P2WPKH
    case 2: purpose = 84; return true; // P2WPKH
    case 3: purpose = 86; return true; // P2TR key path
    default: return false;             // 0xff reserved / undefined
    }
}
} // namespace

bool LocatorToBip32Path(const HdLocator& loc, uint8_t network_id, std::vector<uint32_t>& path)
{
    path.clear();
    uint32_t purpose = 0;
    if (!FamilyToPurpose(loc.source_family, purpose)) return false; // reserved/unknown family
    if (network_id > 0x03) return false;                            // the QD4 record format defines 0x00..0x03 only

    // QD4 record format: coin_type is 0 for Bitcoin mainnet (network_id 0x00) and 1 for the
    // test networks (0x01 testnet, 0x02 signet, 0x03 regtest).
    const uint32_t coin_type = (network_id == 0x00) ? 0u : 1u;

    constexpr uint32_t H = 0x80000000u; // hardened bit
    path = {
        H | purpose,
        H | coin_type,
        H | static_cast<uint32_t>(loc.account), // account < 2^16, no hardened-bit overlap
        static_cast<uint32_t>(loc.change),      // non-hardened branch
        loc.item_index,                         // non-hardened, < 2^31
    };
    return true;
}

bool HeaderCoreToBip32Path(std::span<const unsigned char> header_core, std::vector<uint32_t>& path)
{
    path.clear();
    HdLocator loc;
    if (!ParseHdLocator(header_core, loc)) return false;
    const uint8_t network_id = header_core[5]; // header_core byte 5 = network_id
    return LocatorToBip32Path(loc, network_id, path);
}

// ================= Registration message ==============

std::vector<unsigned char> EncodeClaimContext(const ClaimContext& c)
{
    CborMap m;
    m.AddUintKeyUint(0, c.purpose);
    m.AddUintKeyUint(1, c.action);
    m.AddUintKeyBytes(2, c.predecessor_root); // empty byte string when no predecessor
    m.AddUintKeyText(3, c.scheme_id);
    return m.Finalize();
}

std::array<unsigned char, 32> ComputeClaimContextHash(const ClaimContext& c)
{
    const std::vector<unsigned char> cbor = EncodeClaimContext(c);
    return TaggedHashBytes("QD4/v1/claim-context", cbor);
}

std::array<unsigned char, 32> ComputeAuthorityHash(uint8_t authority_profile,
                                                   std::span<const unsigned char> authority_commitment)
{
    std::vector<unsigned char> pre;
    pre.reserve(1 + authority_commitment.size());
    pre.push_back(static_cast<unsigned char>(authority_profile));
    pre.insert(pre.end(), authority_commitment.begin(), authority_commitment.end());
    return TaggedHashBytes("QD4/v1/authority", pre);
}

std::array<unsigned char, 32> ComputeRegistrationMessage(std::span<const unsigned char> header_core,
                                                         uint32_t leaf_index,
                                                         std::span<const unsigned char> asset_hash,
                                                         std::span<const unsigned char> authority_hash,
                                                         std::span<const unsigned char> claim_context_hash)
{
    std::vector<unsigned char> pre;
    pre.reserve(header_core.size() + 4 + asset_hash.size() + authority_hash.size() +
                claim_context_hash.size());
    pre.insert(pre.end(), header_core.begin(), header_core.end());
    AppendU32Be(pre, leaf_index);
    pre.insert(pre.end(), asset_hash.begin(), asset_hash.end());
    pre.insert(pre.end(), authority_hash.begin(), authority_hash.end());
    pre.insert(pre.end(), claim_context_hash.begin(), claim_context_hash.end());
    return TaggedHashBytes("QD4/v1/registration", pre);
}

// ================ Use-authorization message =================

bool ValidateUseContext(const UseContext& u)
{
    if (u.action != 0 && u.action != 1) return false;      // 0 recovery / 1 migration
    if (u.record_hash.size() != 32) return false;          // structurally 32B, re-asserted
    if (u.asset_hash.size() != 32) return false;
    if (u.nonce.size() != 32) return false;
    if (u.destination.empty()) return false;               // destination MUST be present
    if (u.policy_id.empty()) return false;                 // policy_id MUST be present
    return true;
}

std::vector<unsigned char> EncodeUseContext(const UseContext& u)
{
    CborMap m;
    m.AddUintKeyUint(0, u.action);
    m.AddUintKeyBytes(1, u.record_hash);
    m.AddUintKeyBytes(2, u.asset_hash);
    m.AddUintKeyBytes(3, u.destination);
    m.AddUintKeyBytes(4, u.nonce);
    m.AddUintKeyBytes(5, u.policy_id);
    return m.Finalize();
}

std::array<unsigned char, 32> ComputeUseAuthorizationMessage(const UseContext& u)
{
    const std::vector<unsigned char> cbor = EncodeUseContext(u);
    return TaggedHashBytes("QD4/v1/use-authorization", cbor);
}

} // namespace QSAVE::seedproof::qd4recon
