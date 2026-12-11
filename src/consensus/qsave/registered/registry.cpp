// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/registered/registry.h>

#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <crypto/sha256.h>
#include <crypto/slhdsa.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <limits>
#include <map>
#include <mutex>
#include <string_view>

namespace QSAVE::registered {

namespace recon = QSAVE::seedproof::qd4recon;

namespace {

uint256 Tagged(std::string_view tag, std::span<const unsigned char> data)
{
    unsigned char th[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size()).Finalize(th);
    uint256 out;
    CSHA256().Write(th, sizeof(th)).Write(th, sizeof(th)).Write(data.data(), data.size()).Finalize(out.begin());
    return out;
}

void Put16(std::vector<unsigned char>& v, uint16_t x)
{
    v.push_back(static_cast<unsigned char>(x));
    v.push_back(static_cast<unsigned char>(x >> 8));
}
void Put32(std::vector<unsigned char>& v, uint32_t x)
{
    for (int i = 0; i < 4; ++i) v.push_back(static_cast<unsigned char>(x >> (8 * i)));
}

//! A bounds-checked reader. Every Get returns false once the input is short;
//! the caller requires Done() at the end, so nothing is ever read past the end
//! and nothing is left over.
class Reader
{
public:
    explicit Reader(std::span<const unsigned char> s) : m_s{s} {}
    bool U8(uint8_t& x)
    {
        if (m_s.size() < 1) return false;
        x = m_s[0];
        m_s = m_s.subspan(1);
        return true;
    }
    bool U16(uint16_t& x)
    {
        if (m_s.size() < 2) return false;
        x = static_cast<uint16_t>(m_s[0] | (m_s[1] << 8));
        m_s = m_s.subspan(2);
        return true;
    }
    bool U32(uint32_t& x)
    {
        if (m_s.size() < 4) return false;
        x = uint32_t{m_s[0]} | (uint32_t{m_s[1]} << 8) | (uint32_t{m_s[2]} << 16) | (uint32_t{m_s[3]} << 24);
        m_s = m_s.subspan(4);
        return true;
    }
    bool Bytes(size_t n, std::span<const unsigned char>& out)
    {
        if (m_s.size() < n) return false;
        out = m_s.first(n);
        m_s = m_s.subspan(n);
        return true;
    }
    bool Done() const { return m_s.empty(); }

private:
    std::span<const unsigned char> m_s;
};

bool Fail(std::string& error, const char* why)
{
    error = why;
    return false;
}

//! As in the FIPS 205 worst case: the largest number of chain steps one
//! wots_pkFromSig can take over all messages. steps = csum + the three
//! checksum-digit complements, and every csum in [0, 15*len1] is reachable.
uint32_t MaxWotsVerifySteps(uint32_t len1)
{
    uint32_t best = 0;
    for (uint32_t csum = 0; csum <= 15 * len1; ++csum) {
        best = std::max(best, csum + (15 - ((csum >> 8) & 15)) + (15 - ((csum >> 4) & 15)) + (15 - (csum & 15)));
    }
    return best;
}

bool ParseEntry(std::span<const unsigned char> bytes, RegistryEntry& e, std::string& error)
{
    Reader r{bytes};
    uint8_t kind, layout, status, n_src, id_len, ctx_len;
    uint16_t verifier;
    if (!r.U8(e.entry_version) || !r.U8(e.authority_profile) || !r.U8(kind) || !r.U8(e.parameter_set) || !r.U16(verifier) ||
        !r.U8(layout) || !r.U8(status) || !r.U8(e.record_formats) || !r.U8(n_src)) {
        return Fail(error, "registry-entry-truncated");
    }
    if (e.entry_version != ENTRY_VERSION) return Fail(error, "registry-entry-unknown-version");
    if (kind != static_cast<uint8_t>(FactorKind::SIGNATURE_AUTHORITY)) return Fail(error, "registry-entry-unknown-kind");
    if (verifier != static_cast<uint16_t>(VerifierId::SLH_DSA_PURE)) return Fail(error, "registry-entry-unknown-verifier");
    if (layout != static_cast<uint8_t>(MessageLayout::QD4_AUTHORIZATION)) return Fail(error, "registry-entry-unknown-message-layout");
    if (status != static_cast<uint8_t>(EntryStatus::OPTIONAL) && status != static_cast<uint8_t>(EntryStatus::MANDATORY)) {
        return Fail(error, "registry-entry-unknown-status");
    }
    e.kind = static_cast<FactorKind>(kind);
    e.verifier = static_cast<VerifierId>(verifier);
    e.message_layout = static_cast<MessageLayout>(layout);
    e.status = static_cast<EntryStatus>(status);
    if (e.record_formats == 0 || (e.record_formats & ~(FORMAT_BIT_SINGLE | FORMAT_BIT_BATCH | FORMAT_BIT_CHECKABLE)) != 0) {
        return Fail(error, "registry-entry-bad-record-formats");
    }
    if (n_src == 0 || n_src > MAX_SOURCE_PROFILES) return Fail(error, "registry-entry-bad-source-profile-count");
    std::span<const unsigned char> src;
    if (!r.Bytes(n_src, src)) return Fail(error, "registry-entry-truncated");
    e.source_profiles.assign(src.begin(), src.end());
    for (size_t i = 1; i < e.source_profiles.size(); ++i) {
        if (e.source_profiles[i - 1] >= e.source_profiles[i]) return Fail(error, "registry-entry-source-profiles-not-ascending");
    }
    std::span<const unsigned char> id, ctx;
    if (!r.U8(id_len)) return Fail(error, "registry-entry-truncated");
    if (id_len == 0 || id_len > MAX_FACTOR_ID_BYTES) return Fail(error, "registry-entry-bad-factor-id-length");
    if (!r.Bytes(id_len, id) || !r.U32(e.factor_version) || !r.U8(ctx_len) || !r.Bytes(ctx_len, ctx) ||
        !r.U16(e.public_key_bytes) || !r.U32(e.signature_bytes) || !r.U32(e.verify_cost)) {
        return Fail(error, "registry-entry-truncated");
    }
    if (!r.Done()) return Fail(error, "registry-entry-trailing-bytes");
    e.factor_id.assign(id.begin(), id.end());
    e.context.assign(ctx.begin(), ctx.end());

    // The parameter set must be one this build has, and the pinned lengths must be its lengths.
    const slhdsa::Params* p = slhdsa::GetParams(e.parameter_set);
    if (p == nullptr) return Fail(error, "registry-entry-unknown-parameter-set");
    if (e.public_key_bytes != p->pk_bytes || e.signature_bytes != p->sig_bytes) return Fail(error, "registry-entry-length-mismatch");
    // The cost must cover the worst case for the 32-byte authorization message.
    const uint32_t worst = WorstCaseVerifyCompressions(e.parameter_set, 32, e.context.size());
    if (worst == 0 || e.verify_cost < worst) return Fail(error, "registry-entry-cost-below-worst-case");
    return true;
}

std::mutex g_registry_mutex;
std::map<ChainType, std::shared_ptr<const Registry>> g_registries;

} // namespace

bool RegistryEntry::AcceptsFormat(uint8_t format_id) const
{
    switch (format_id) {
    case 0x41: return (record_formats & FORMAT_BIT_SINGLE) != 0;
    case 0x42: return (record_formats & FORMAT_BIT_BATCH) != 0;
    case 0x43: return (record_formats & FORMAT_BIT_CHECKABLE) != 0;
    default: return false;
    }
}

bool RegistryEntry::AcceptsSourceProfile(uint8_t source_profile_id) const
{
    return std::find(source_profiles.begin(), source_profiles.end(), source_profile_id) != source_profiles.end();
}

const RegistryEntry* Registry::Find(uint8_t authority_profile) const
{
    for (const RegistryEntry& e : entries) {
        if (e.authority_profile == authority_profile) return &e;
    }
    return nullptr;
}

bool Registry::HeightWithinCutoff(int height) const
{
    if (height < 0) return false;
    switch (cutoff_rule) {
    case CutoffRule::INCLUSIVE: return height <= watermark_cutoff_height;
    case CutoffRule::EXCLUSIVE: return height < watermark_cutoff_height;
    }
    return false; // unknown rule: no height is within advance registration
}

std::vector<unsigned char> EncodeEntry(const RegistryEntry& e)
{
    std::vector<unsigned char> v;
    v.push_back(e.entry_version);
    v.push_back(e.authority_profile);
    v.push_back(static_cast<uint8_t>(e.kind));
    v.push_back(e.parameter_set);
    Put16(v, static_cast<uint16_t>(e.verifier));
    v.push_back(static_cast<uint8_t>(e.message_layout));
    v.push_back(static_cast<uint8_t>(e.status));
    v.push_back(e.record_formats);
    v.push_back(static_cast<uint8_t>(e.source_profiles.size()));
    v.insert(v.end(), e.source_profiles.begin(), e.source_profiles.end());
    v.push_back(static_cast<uint8_t>(e.factor_id.size()));
    v.insert(v.end(), e.factor_id.begin(), e.factor_id.end());
    Put32(v, e.factor_version);
    v.push_back(static_cast<uint8_t>(e.context.size()));
    v.insert(v.end(), e.context.begin(), e.context.end());
    Put16(v, e.public_key_bytes);
    Put32(v, e.signature_bytes);
    Put32(v, e.verify_cost);
    return v;
}

std::vector<unsigned char> EncodeRegistry(const Registry& r)
{
    std::vector<unsigned char> v(REGISTRY_MAGIC, REGISTRY_MAGIC + 4);
    v.push_back(r.version);
    v.push_back(r.network_id);
    Put32(v, static_cast<uint32_t>(r.watermark_cutoff_height));
    v.push_back(static_cast<uint8_t>(r.cutoff_rule));
    v.push_back(static_cast<uint8_t>(r.successor_rule));
    v.push_back(static_cast<uint8_t>(r.duplicate_rule));
    v.push_back(static_cast<uint8_t>(r.release_rule));
    Put32(v, r.min_cutoff_to_enforcement_gap);
    v.push_back(static_cast<uint8_t>(r.entries.size()));
    for (const RegistryEntry& e : r.entries) {
        const std::vector<unsigned char> eb = EncodeEntry(e);
        Put16(v, static_cast<uint16_t>(eb.size()));
        v.insert(v.end(), eb.begin(), eb.end());
    }
    return v;
}

uint256 EntryHash(std::span<const unsigned char> entry_bytes) { return Tagged("QSAVE/registry/entry/v1", entry_bytes); }
uint256 RegistryHash(std::span<const unsigned char> artifact) { return Tagged("QSAVE/registry/v1", artifact); }

bool LoadRegistry(std::span<const unsigned char> artifact, const uint256* expected_hash, Registry& out, std::string& error)
{
    out = Registry{};
    Registry r;
    r.hash = RegistryHash(artifact);
    if (expected_hash != nullptr && r.hash != *expected_hash) return Fail(error, "registry-hash-mismatch");

    Reader rd{artifact};
    std::span<const unsigned char> magic;
    uint8_t cutoff_rule, successor_rule, duplicate_rule, release_rule, n_entries;
    uint32_t cutoff;
    if (!rd.Bytes(4, magic)) return Fail(error, "registry-truncated");
    if (std::memcmp(magic.data(), REGISTRY_MAGIC, 4) != 0) return Fail(error, "registry-bad-magic");
    if (!rd.U8(r.version)) return Fail(error, "registry-truncated");
    if (r.version != REGISTRY_VERSION) return Fail(error, "registry-unknown-version");
    if (!rd.U8(r.network_id) || !rd.U32(cutoff) || !rd.U8(cutoff_rule) || !rd.U8(successor_rule) || !rd.U8(duplicate_rule) ||
        !rd.U8(release_rule) || !rd.U32(r.min_cutoff_to_enforcement_gap) || !rd.U8(n_entries)) {
        return Fail(error, "registry-truncated");
    }
    if (r.network_id > 3) return Fail(error, "registry-unknown-network");
    if (cutoff > static_cast<uint32_t>(std::numeric_limits<int32_t>::max())) return Fail(error, "registry-bad-cutoff-height");
    r.watermark_cutoff_height = static_cast<int32_t>(cutoff);
    if (cutoff_rule != static_cast<uint8_t>(CutoffRule::INCLUSIVE) && cutoff_rule != static_cast<uint8_t>(CutoffRule::EXCLUSIVE)) {
        return Fail(error, "registry-unknown-cutoff-rule");
    }
    if (successor_rule != static_cast<uint8_t>(SuccessorRule::NONE)) return Fail(error, "registry-unknown-successor-rule");
    if (duplicate_rule != static_cast<uint8_t>(DuplicateRule::EACH_ACCEPTED)) return Fail(error, "registry-unknown-duplicate-rule");
    if (release_rule != static_cast<uint8_t>(ReleaseRule::SINGLE_SOURCE)) return Fail(error, "registry-unknown-release-rule");
    r.cutoff_rule = static_cast<CutoffRule>(cutoff_rule);
    r.successor_rule = static_cast<SuccessorRule>(successor_rule);
    r.duplicate_rule = static_cast<DuplicateRule>(duplicate_rule);
    r.release_rule = static_cast<ReleaseRule>(release_rule);
    if (n_entries == 0 || n_entries > MAX_REGISTRY_ENTRIES) return Fail(error, "registry-bad-entry-count");
    for (uint8_t i = 0; i < n_entries; ++i) {
        uint16_t len;
        std::span<const unsigned char> eb;
        if (!rd.U16(len) || !rd.Bytes(len, eb)) return Fail(error, "registry-truncated");
        RegistryEntry e;
        if (!ParseEntry(eb, e, error)) return false;
        if (!r.entries.empty() && r.entries.back().authority_profile >= e.authority_profile) {
            return Fail(error, "registry-entries-not-ascending");
        }
        r.entries.push_back(std::move(e));
    }
    if (!rd.Done()) return Fail(error, "registry-trailing-bytes");
    // One canonical encoding: what was read must encode back to the same bytes.
    const std::vector<unsigned char> again = EncodeRegistry(r);
    if (again.size() != artifact.size() || !std::equal(again.begin(), again.end(), artifact.begin())) {
        return Fail(error, "registry-not-canonical");
    }
    out = std::move(r);
    error.clear();
    return true;
}

bool ValidateForChain(const Registry& r, uint8_t chain_network_id, int enforcement_height, std::string& error)
{
    if (r.version != REGISTRY_VERSION || r.entries.empty()) return Fail(error, "registry-not-loaded");
    if (r.network_id != chain_network_id) return Fail(error, "registry-wrong-network");
    const int64_t gap = int64_t{enforcement_height} - int64_t{r.watermark_cutoff_height};
    if (gap < int64_t{r.min_cutoff_to_enforcement_gap} || gap < 1) return Fail(error, "registry-enforcement-too-close-to-cutoff");
    error.clear();
    return true;
}

bool VerifyFactorSignature(const RegistryEntry& entry,
                           std::span<const unsigned char> public_key,
                           std::span<const unsigned char> message,
                           std::span<const unsigned char> signature)
{
    switch (entry.verifier) {
    case VerifierId::SLH_DSA_PURE: {
        const slhdsa::Params* p = slhdsa::GetParams(entry.parameter_set);
        if (p == nullptr) return false;
        if (public_key.size() != entry.public_key_bytes || signature.size() != entry.signature_bytes) return false;
        return slhdsa::Verify(p->id, public_key, message, entry.context, signature);
    }
    }
    return false; // a verifier this build does not have
}

bool AuthorizationMessage(const RegistryEntry& entry, const uint256& transaction_message, uint256& out)
{
    switch (entry.message_layout) {
    case MessageLayout::QD4_AUTHORIZATION: {
        recon::CborMap m;
        m.AddUintKeyBytes(0, entry.factor_id);
        m.AddUintKeyUint(1, entry.factor_version);
        m.AddUintKeyBytes(2, std::span<const unsigned char>{transaction_message.begin(), 32});
        const std::vector<unsigned char> cbor = m.Finalize();
        if (cbor.empty()) return false;
        const auto h = recon::TaggedHash("QD4/v1/authorization", cbor);
        std::memcpy(out.begin(), h.data(), 32);
        return true;
    }
    }
    return false;
}

uint32_t WorstCaseVerifyCompressions(uint8_t parameter_set, size_t message_bytes, size_t context_bytes)
{
    const slhdsa::Params* p = slhdsa::GetParams(parameter_set);
    if (p == nullptr || context_bytes > slhdsa::MAX_CONTEXT_BYTES) return 0;
    // Everything except the F calls is the same for every signature of a given
    // message length, so count it once on an all-zero (invalid) signature, which
    // the verifier processes in full before it rejects it.
    const std::vector<unsigned char> pk(p->pk_bytes, 0), sig(p->sig_bytes, 0), msg(message_bytes, 0), ctx(context_bytes, 0);
    slhdsa::VerifyStats st;
    (void)slhdsa::Verify(p->id, pk, msg, ctx, sig, &st);
    const uint64_t total = st.sha256_blocks + st.sha512_blocks;
    if (total == 0 || st.hmsg_calls != 1 || total < st.f_calls) return 0;
    // Each F call is one SHA-256 block for every parameter set (22 + n + 9 <= 64).
    const uint64_t worst = (total - st.f_calls) + uint64_t{p->k} + uint64_t{p->d} * MaxWotsVerifySteps(2 * p->n);
    return worst > std::numeric_limits<uint32_t>::max() ? 0 : static_cast<uint32_t>(worst);
}

bool NetworkIdForChain(ChainType chain, uint8_t& network_id)
{
    switch (chain) {
    case ChainType::MAIN: network_id = 0; return true;
    case ChainType::TESTNET:
    case ChainType::TESTNET4: network_id = 1; return true;
    case ChainType::SIGNET: network_id = 2; return true;
    case ChainType::REGTEST: network_id = 3; return true;
    }
    return false;
}

namespace {
std::atomic<bool> g_signet_is_qsave_devnet{false};
} // namespace

void SetSignetIsQSAVEDevnet(bool is_devnet)
{
    g_signet_is_qsave_devnet.store(is_devnet);
}

bool ChainMayHaveRegistry(ChainType chain)
{
    // No registry is pinned for any production or public test chain. The
    // development network (a custom signet with the devnet profile) takes an
    // operator-supplied registry as regtest does.
    if (chain == ChainType::SIGNET) return g_signet_is_qsave_devnet.load();
    return chain == ChainType::REGTEST;
}

bool PinRegistryForChain(ChainType chain,
                         std::span<const unsigned char> artifact,
                         const uint256& pinned_hash,
                         int enforcement_height,
                         std::shared_ptr<const Registry>& out,
                         std::string& error)
{
    out.reset();
    if (!ChainMayHaveRegistry(chain)) return Fail(error, "registry-not-allowed-on-this-chain");
    uint8_t network_id;
    if (!NetworkIdForChain(chain, network_id)) return Fail(error, "registry-unknown-chain");
    Registry r;
    if (!LoadRegistry(artifact, &pinned_hash, r, error)) return false;
    if (!ValidateForChain(r, network_id, enforcement_height, error)) return false;
    out = std::make_shared<const Registry>(std::move(r));
    return true;
}

std::shared_ptr<const Registry> ActiveRegistry(ChainType chain)
{
    const std::lock_guard<std::mutex> lock{g_registry_mutex};
    const auto it = g_registries.find(chain);
    return it == g_registries.end() ? nullptr : it->second;
}

bool SetActiveRegistry(ChainType chain, std::shared_ptr<const Registry> registry)
{
    if (!ChainMayHaveRegistry(chain)) return false;
    if (registry) {
        uint8_t network_id;
        if (!NetworkIdForChain(chain, network_id) || registry->network_id != network_id) return false;
    }
    const std::lock_guard<std::mutex> lock{g_registry_mutex};
    if (registry) {
        g_registries[chain] = std::move(registry);
    } else {
        g_registries.erase(chain);
    }
    return true;
}

} // namespace QSAVE::registered
