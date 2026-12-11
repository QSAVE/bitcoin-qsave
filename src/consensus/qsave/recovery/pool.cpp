// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/recovery/pool.h>

#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <crypto/sha256.h>
#include <script/interpreter.h>

#include <algorithm>
#include <map>
#include <set>

namespace QSAVE {
namespace recovery {

namespace {

uint256 PoolTaggedHash(const std::string& tag, std::span<const unsigned char> msg)
{
    uint256 tag_hash;
    CSHA256().Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size()).Finalize(tag_hash.begin());
    uint256 out;
    CSHA256().Write(tag_hash.begin(), 32).Write(tag_hash.begin(), 32).Write(msg.data(), msg.size()).Finalize(out.begin());
    return out;
}

void PutU32(std::vector<unsigned char>& out, uint32_t v)
{
    for (int i = 0; i < 4; ++i) out.push_back((v >> (8 * i)) & 0xff);
}

void PutMember(std::vector<unsigned char>& out, const PoolMember& m)
{
    // A key that is not 33 bytes encodes as 33 zero bytes, which never validates.
    if (m.classical.size() == CPubKey::COMPRESSED_SIZE) {
        out.insert(out.end(), m.classical.begin(), m.classical.end());
    } else {
        out.insert(out.end(), CPubKey::COMPRESSED_SIZE, 0);
    }
    out.insert(out.end(), m.pq_key_hash.begin(), m.pq_key_hash.end());
}

//! A reader over a byte span; every read fails closed.
struct Reader {
    std::span<const unsigned char> s;
    bool ok{true};
    uint8_t U8()
    {
        if (s.empty()) { ok = false; return 0; }
        const uint8_t v = s[0];
        s = s.subspan(1);
        return v;
    }
    uint32_t UN(size_t width)
    {
        if (s.size() < width) { ok = false; s = {}; return 0; }
        uint32_t v = 0;
        for (size_t i = 0; i < width; ++i) v |= uint32_t{s[i]} << (8 * i);
        s = s.subspan(width);
        return v;
    }
    int64_t I64()
    {
        if (s.size() < 8) { ok = false; s = {}; return 0; }
        uint64_t v = 0;
        for (size_t i = 0; i < 8; ++i) v |= uint64_t{s[i]} << (8 * i);
        s = s.subspan(8);
        return static_cast<int64_t>(v);
    }
    std::span<const unsigned char> Bytes(size_t n)
    {
        if (s.size() < n) { ok = false; s = {}; return {}; }
        const auto out = s.first(n);
        s = s.subspan(n);
        return out;
    }
    PoolMember Member()
    {
        PoolMember m;
        const auto key = Bytes(CPubKey::COMPRESSED_SIZE);
        const auto hash = Bytes(32);
        if (!ok) return m;
        m.classical = CPubKey(key);
        std::copy(hash.begin(), hash.end(), m.pq_key_hash.begin());
        return m;
    }
};

//! Non-push opcodes a script executes at most, counted the way the
//! interpreter counts them for the 201 limit: every opcode above OP_16, plus
//! the key count of every OP_CHECKMULTISIG(VERIFY).
size_t CountOps(const CScript& script)
{
    size_t ops = 0;
    opcodetype op, last = OP_INVALIDOPCODE;
    std::vector<unsigned char> data;
    for (CScript::const_iterator it = script.begin(); it != script.end();) {
        if (!script.GetOp(it, op, data)) return SIZE_MAX;
        if (op > OP_16) ++ops;
        if (op == OP_CHECKMULTISIG || op == OP_CHECKMULTISIGVERIFY) {
            ops += (last >= OP_1 && last <= OP_16) ? CScript::DecodeOP_N(last) : 20;
        }
        last = op;
    }
    return ops;
}

void AppendThreshold(CScript& script, uint8_t threshold, const std::vector<PoolMember>& members, bool verify)
{
    script << CScript::EncodeOP_N(threshold);
    for (const PoolMember& m : members) script << std::vector<unsigned char>(m.classical.begin(), m.classical.end());
    script << CScript::EncodeOP_N(static_cast<int>(members.size()));
    script << (verify ? OP_CHECKMULTISIGVERIFY : OP_CHECKMULTISIG);
}

void AppendLevelBody(CScript& script, const PoolControl& control, const PoolLevel& level)
{
    for (size_t k = 0; k < level.groups.size(); ++k) {
        const PoolGroup& g = control.groups[level.groups[k]];
        AppendThreshold(script, g.threshold, g.members, /*verify=*/k + 1 < level.groups.size());
    }
}

void AppendLevelsFrom(CScript& script, const PoolControl& control, size_t i)
{
    if (i + 1 == control.levels.size()) {
        AppendLevelBody(script, control, control.levels[i]);
        return;
    }
    script << OP_IF;
    AppendLevelBody(script, control, control.levels[i]);
    script << OP_ELSE;
    AppendLevelsFrom(script, control, i + 1);
    script << OP_ENDIF;
}

//! The level selectors, bottom first, that reach `level`: the outermost OP_IF
//! reads the top item, so the item for depth 0 is the last one here.
std::vector<std::vector<unsigned char>> LevelSelectors(const PoolControl& control, size_t level)
{
    std::vector<std::vector<unsigned char>> out;
    if (level + 1 < control.levels.size()) out.push_back({0x01}); // take the branch at depth `level`
    for (size_t i = 0; i < level; ++i) out.emplace_back();        // decline every branch above it
    return out;
}

bool GroupListValid(const std::vector<uint8_t>& groups, size_t n_groups)
{
    if (groups.empty() || groups.size() > POOL_MAX_GROUPS) return false;
    for (size_t i = 0; i < groups.size(); ++i) {
        if (groups[i] >= n_groups) return false;
        if (i > 0 && groups[i] <= groups[i - 1]) return false;
    }
    return true;
}

//! The real verifier: SLH-DSA (FIPS 205) through the registry entry's dispatch.
class SlhDsaPoolAuthVerifier final : public IPoolAuthVerifier
{
public:
    bool Verify(const PoolControl& control, const PoolAuth& auth, const std::vector<PoolSigner>& required,
                const uint256& message, const char*& reason) const override
    {
        reason = "pool-auth-signer-set";
        if (required.empty() || auth.signatures.size() != required.size()) return false;
        for (size_t i = 0; i < required.size(); ++i) {
            if (i > 0 && !(required[i - 1] < required[i])) return false;
            if (auth.signatures[i].signer != required[i]) return false;
        }
        uint256 authorization_message;
        reason = "pool-auth-message-layout";
        if (!registered::AuthorizationMessage(control.pq_entry, message, authorization_message)) return false;
        // Every key hash first (cheap), then every signature.
        for (const PoolAuthSignature& s : auth.signatures) {
            const PoolMember* member = nullptr;
            if (s.signer.group == POOL_ROLE_VETO) {
                if (s.signer.member < control.veto_holders.size()) member = &control.veto_holders[s.signer.member];
            } else if (s.signer.group < control.groups.size() && s.signer.member < control.groups[s.signer.group].members.size()) {
                member = &control.groups[s.signer.group].members[s.signer.member];
            }
            reason = "pool-auth-unknown-holder";
            if (member == nullptr) return false;
            reason = "pool-auth-key-length";
            if (s.public_key.size() != control.pq_entry.public_key_bytes || s.signature.size() != control.pq_entry.signature_bytes) return false;
            const auto hash = seedproof::qd4recon::ComputeAuthorityHash(control.pq_entry.authority_profile, s.public_key);
            reason = "pool-auth-key-not-in-profile";
            if (!std::equal(hash.begin(), hash.end(), member->pq_key_hash.begin())) return false;
        }
        reason = "pool-auth-signature";
        for (const PoolAuthSignature& s : auth.signatures) {
            if (!registered::VerifyFactorSignature(control.pq_entry, s.public_key, authorization_message, s.signature)) return false;
        }
        reason = "";
        return true;
    }
};

//! The one pool authorization verifier, under its id. Fixed: nothing writes to it.
const std::map<uint256, const IPoolAuthVerifier*>& PoolVerifiers()
{
    static const SlhDsaPoolAuthVerifier real;
    static const std::map<uint256, const IPoolAuthVerifier*> map{{SlhDsaPoolAuthVerifierId(), &real}};
    return map;
}

} // namespace

bool operator==(const PoolControl& a, const PoolControl& b)
{
    return a.Encode() == b.Encode();
}

std::vector<unsigned char> PoolControl::Encode() const
{
    std::vector<unsigned char> out(std::begin(POOL_CONTROL_MAGIC), std::end(POOL_CONTROL_MAGIC));
    out.push_back(version);
    const std::vector<unsigned char> entry = registered::EncodeEntry(pq_entry);
    out.push_back(entry.size() & 0xff);
    out.push_back((entry.size() >> 8) & 0xff);
    out.insert(out.end(), entry.begin(), entry.end());
    out.push_back(static_cast<unsigned char>(groups.size()));
    for (const PoolGroup& g : groups) {
        out.push_back(g.threshold);
        out.push_back(static_cast<unsigned char>(g.members.size()));
        for (const PoolMember& m : g.members) PutMember(out, m);
    }
    out.push_back(static_cast<unsigned char>(levels.size()));
    for (const PoolLevel& l : levels) {
        out.push_back(static_cast<unsigned char>(l.groups.size()));
        out.insert(out.end(), l.groups.begin(), l.groups.end());
        PutU32(out, l.delay_blocks);
    }
    out.push_back(static_cast<unsigned char>(veto_holders.size()));
    for (const PoolMember& m : veto_holders) PutMember(out, m);
    out.push_back(static_cast<unsigned char>(veto_fix));
    PutU32(out, veto_confirm_blocks);
    out.push_back(min_veto_holders);
    PutU32(out, removal_effect_delay_blocks);
    out.push_back(owner_beats_pending);
    out.push_back(profile_change_enabled);
    out.push_back(static_cast<unsigned char>(profile_change_groups.size()));
    out.insert(out.end(), profile_change_groups.begin(), profile_change_groups.end());
    PutU32(out, profile_change_delay_blocks);
    const auto rate = static_cast<uint64_t>(rate_limit_sats);
    for (int i = 0; i < 8; ++i) out.push_back((rate >> (8 * i)) & 0xff);
    PutU32(out, rate_window_blocks);
    return out;
}

uint256 PoolControlHash(const PoolControl& control)
{
    return PoolTaggedHash("QSAVE/recovery/pool-control/v1", control.Encode());
}

std::optional<PoolControl> DecodePoolControl(std::span<const unsigned char> bytes)
{
    Reader r{bytes};
    const auto magic = r.Bytes(4);
    if (!r.ok || !std::equal(magic.begin(), magic.end(), std::begin(POOL_CONTROL_MAGIC))) return std::nullopt;
    PoolControl c;
    c.version = r.U8();
    const size_t entry_len = r.UN(2);
    const auto entry_bytes = r.Bytes(entry_len);
    if (!r.ok) return std::nullopt;
    {
        // The entry is parsed by the registry loader, inside a one-entry
        // registry, so that one parser decides what an entry is.
        registered::Registry shell;
        shell.version = registered::REGISTRY_VERSION;
        shell.network_id = 3;
        shell.cutoff_rule = registered::CutoffRule::INCLUSIVE;
        shell.successor_rule = registered::SuccessorRule::NONE;
        shell.duplicate_rule = registered::DuplicateRule::EACH_ACCEPTED;
        shell.release_rule = registered::ReleaseRule::SINGLE_SOURCE;
        std::vector<unsigned char> artifact = registered::EncodeRegistry(shell); // ends with n_entries = 0
        if (artifact.empty()) return std::nullopt;
        artifact.back() = 1;
        artifact.push_back(entry_len & 0xff);
        artifact.push_back((entry_len >> 8) & 0xff);
        artifact.insert(artifact.end(), entry_bytes.begin(), entry_bytes.end());
        registered::Registry loaded;
        std::string error;
        if (!registered::LoadRegistry(artifact, nullptr, loaded, error) || loaded.entries.size() != 1) return std::nullopt;
        c.pq_entry = loaded.entries[0];
    }
    const size_t n_groups = r.U8();
    if (!r.ok || n_groups > POOL_MAX_GROUPS) return std::nullopt;
    for (size_t g = 0; g < n_groups; ++g) {
        PoolGroup group;
        group.threshold = r.U8();
        const size_t n_members = r.U8();
        if (!r.ok || n_members > POOL_MAX_MEMBERS) return std::nullopt;
        for (size_t m = 0; m < n_members; ++m) group.members.push_back(r.Member());
        c.groups.push_back(std::move(group));
    }
    const size_t n_levels = r.U8();
    if (!r.ok || n_levels > POOL_MAX_LEVELS) return std::nullopt;
    for (size_t l = 0; l < n_levels; ++l) {
        PoolLevel level;
        const size_t n = r.U8();
        if (!r.ok || n > POOL_MAX_GROUPS) return std::nullopt;
        for (size_t i = 0; i < n; ++i) level.groups.push_back(r.U8());
        level.delay_blocks = r.UN(4);
        c.levels.push_back(std::move(level));
    }
    const size_t n_veto = r.U8();
    if (!r.ok || n_veto > POOL_MAX_VETO_HOLDERS) return std::nullopt;
    for (size_t v = 0; v < n_veto; ++v) c.veto_holders.push_back(r.Member());
    c.veto_fix = static_cast<VetoFix>(r.U8());
    c.veto_confirm_blocks = r.UN(4);
    c.min_veto_holders = r.U8();
    c.removal_effect_delay_blocks = r.UN(4);
    c.owner_beats_pending = r.U8();
    c.profile_change_enabled = r.U8();
    const size_t n_pc = r.U8();
    if (!r.ok || n_pc > POOL_MAX_GROUPS) return std::nullopt;
    for (size_t i = 0; i < n_pc; ++i) c.profile_change_groups.push_back(r.U8());
    c.profile_change_delay_blocks = r.UN(4);
    c.rate_limit_sats = r.I64();
    c.rate_window_blocks = r.UN(4);
    if (!r.ok || !r.s.empty()) return std::nullopt;
    const std::vector<unsigned char> again = c.Encode();
    if (again.size() != bytes.size() || !std::equal(again.begin(), again.end(), bytes.begin())) return std::nullopt;
    return c;
}

size_t PoolLevelSignatureCount(const PoolControl& control, size_t level)
{
    if (level >= control.levels.size()) return 0;
    size_t n = 0;
    for (uint8_t g : control.levels[level].groups) {
        if (g < control.groups.size()) n += control.groups[g].threshold;
    }
    return n;
}

size_t PoolAuthBytes(const PoolControl& control, size_t count)
{
    return 3 + count * (2 + 2 + size_t{control.pq_entry.public_key_bytes} + 4 + size_t{control.pq_entry.signature_bytes});
}

bool ValidatePoolControl(const PoolControl& c, std::string& error)
{
    const auto fail = [&error](const std::string& why) {
        error = "QSAVE pool control: " + why;
        return false;
    };
    if (c.version != POOL_CONTROL_VERSION) return fail("unknown version");
    // The whole structure must survive its own strict decoder (this also runs
    // the registry loader over the Profile S entry).
    const std::vector<unsigned char> enc = c.Encode();
    if (!DecodePoolControl(enc).has_value()) return fail("does not decode (a count out of range, or a Profile S entry the registry loader refuses)");
    if (c.pq_entry.kind != registered::FactorKind::SIGNATURE_AUTHORITY) return fail("the Profile S entry is not a signature authority");

    if (c.groups.empty()) return fail("no group");
    if (c.levels.empty()) return fail("no level");
    std::set<std::vector<unsigned char>> keys;
    std::set<uint256> pq_hashes;
    const auto check_member = [&](const PoolMember& m) -> const char* {
        if (!m.classical.IsCompressed() || !m.classical.IsFullyValid()) return "invalid or uncompressed classical key";
        if (m.pq_key_hash.IsNull()) return "null Profile S key hash";
        if (!keys.insert(std::vector<unsigned char>(m.classical.begin(), m.classical.end())).second) return "a classical key appears twice";
        if (!pq_hashes.insert(m.pq_key_hash).second) return "a Profile S key hash appears twice";
        return nullptr;
    };
    for (const PoolGroup& g : c.groups) {
        if (g.members.empty()) return fail("a group with no member");
        if (g.threshold == 0 || g.threshold > g.members.size()) return fail("a threshold of zero or above the group size");
        for (const PoolMember& m : g.members) {
            if (const char* why = check_member(m)) return fail(why);
        }
    }
    for (const PoolMember& m : c.veto_holders) {
        if (const char* why = check_member(m)) return fail(why);
    }
    for (size_t i = 0; i < c.levels.size(); ++i) {
        const PoolLevel& l = c.levels[i];
        if (!GroupListValid(l.groups, c.groups.size())) return fail("a level with no group, an unknown group, or groups out of order");
        for (size_t j = 0; j < i; ++j) {
            if (c.levels[j].groups == l.groups) return fail("two levels name the same groups");
        }
        // A level that pays at once leaves the veto holders nothing to veto.
        if (!c.veto_holders.empty() && l.delay_blocks == 0) return fail("a level with no delay while veto holders exist");
    }
    switch (c.veto_fix) {
    case VetoFix::NONE:
    case VetoFix::REMOVAL_BY_OTHERS:
    case VetoFix::LAPSE_UNLESS_CONFIRMED:
    case VetoFix::REMOVAL_BY_OTHERS_AND_LAPSE:
    case VetoFix::TWO_HOLDERS:
    case VetoFix::REMOVAL_RECORDED:
    case VetoFix::REMOVAL_RECORDED_AND_LAPSE:
        break;
    default:
        return fail("unknown veto fix");
    }
    if (c.veto_fix == VetoFix::NONE &&
        (c.veto_confirm_blocks != 0 || c.min_veto_holders != 0 || c.removal_effect_delay_blocks != 0)) {
        return fail("veto-fix values set while the fix is off");
    }
    if (c.AnyRemoval()) {
        if (c.veto_holders.size() < 3) return fail("removal by the other holders needs at least three veto holders");
        if (c.min_veto_holders == 0 || c.min_veto_holders > c.veto_holders.size()) return fail("min_veto_holders out of range");
        // With the lapse rule a lone remaining holder's veto would always lapse.
        if (c.LapseUnlessConfirmed() && c.min_veto_holders < 2) return fail("removal with the lapse rule needs min_veto_holders of at least 2");
        if (c.RemovalByCertificate() && c.removal_effect_delay_blocks != 0) return fail("removal_effect_delay_blocks is for the recorded variant and must be 0 here");
    } else if (c.veto_fix != VetoFix::NONE && (c.min_veto_holders != 0 || c.removal_effect_delay_blocks != 0)) {
        return fail("removal values set without a removal rule");
    }
    if (c.LapseUnlessConfirmed()) {
        if (c.veto_holders.size() < 2) return fail("a confirmed veto needs at least two veto holders");
        if (c.veto_confirm_blocks == 0) return fail("zero confirmation period");
    } else if (c.veto_fix != VetoFix::NONE && c.veto_confirm_blocks != 0) {
        return fail("veto_confirm_blocks set without the lapse rule");
    }
    if (c.TwoHolderVeto() && c.veto_holders.size() < 2) return fail("a two-holder veto needs at least two veto holders");
    if (c.owner_beats_pending > 1) return fail("owner_beats_pending is not 0 or 1");
    if (c.profile_change_enabled > 1) return fail("profile_change_enabled is not 0 or 1");
    if (c.profile_change_enabled == 1) {
        if (!GroupListValid(c.profile_change_groups, c.groups.size())) return fail("profile-change groups invalid");
        if (c.profile_change_delay_blocks == 0) return fail("a profile change with no delay");
    } else if (!c.profile_change_groups.empty() || c.profile_change_delay_blocks != 0) {
        return fail("profile-change values set while the switch is off");
    }
    if (c.rate_limit_sats < 0) return fail("negative rate limit");
    if ((c.rate_limit_sats == 0) != (c.rate_window_blocks == 0)) return fail("rate limit and window must be set together");
    // FAIL CLOSED on the switch whose rule is NOT BUILT. The fields are
    // in the encoding (so turning one on later is a profile value and a new
    // hash, not a new format), but no consensus rule reads them yet, and a
    // profile must never claim a protection the node does not enforce.
    if (c.profile_change_enabled == 1) return fail("profile_change_enabled is set, and the on-chain profile change is not built");

    // Script limits. The scripts must run on every node, old and new, and be
    // relayed: 201 counted opcodes, and the standard 3,600-byte witness script.
    constexpr size_t METADATA_BYTES = 400; // above the metadata of any template kind (template.h)
    constexpr size_t MAX_WITNESS_SCRIPT_BYTES = 3600;
    constexpr size_t MAX_WITNESS_ITEMS = 100;
    CScript governance;
    governance << OP_IF << OP_1 << OP_ELSE;
    AppendGovernanceLimb(governance, c);
    governance << OP_ENDIF;
    CScript veto;
    veto << OP_IF << OP_1 << OP_ELSE;
    AppendVetoLimb(veto, c);
    veto << OP_ENDIF;
    for (const CScript* s : {&governance, &veto}) {
        if (s->size() + METADATA_BYTES > MAX_WITNESS_SCRIPT_BYTES) return fail("a script exceeds 3,600 bytes");
        if (CountOps(*s) + 8 > MAX_OPS_PER_SCRIPT) return fail("a script exceeds 201 counted opcodes");
    }
    size_t max_sigs = c.veto_holders.empty() ? 0 : c.veto_holders.size() - 1; // a removal: every other holder
    for (size_t i = 0; i < c.levels.size(); ++i) {
        const size_t sigs = PoolLevelSignatureCount(c, i);
        max_sigs = std::max(max_sigs, sigs);
        if (sigs + c.levels[i].groups.size() + c.levels.size() + 2 > MAX_WITNESS_ITEMS) return fail("a release witness exceeds 100 items");
    }
    if (c.profile_change_enabled == 1) {
        size_t sigs = 0;
        for (uint8_t g : c.profile_change_groups) sigs += c.groups[g].threshold;
        max_sigs = std::max(max_sigs, sigs);
    }
    // The largest authorization must fit the record carrier (record.h: 255
    // chunks of 400 bytes for this kind).
    if (PoolAuthBytes(c, max_sigs) > size_t{255} * 400) return fail("the largest authorization does not fit the carrier");
    return true;
}

void AppendGovernanceLimb(CScript& script, const PoolControl& control)
{
    if (control.levels.empty()) {
        script << OP_0; // never satisfiable; such a structure does not validate
        return;
    }
    AppendLevelsFrom(script, control, 0);
}

void RemainingVetoHolders(const PoolControl& control, uint16_t excluded,
                          std::vector<CPubKey>& keys, std::vector<uint8_t>& indexes)
{
    keys.clear();
    indexes.clear();
    for (size_t i = 0; i < control.veto_holders.size(); ++i) {
        if ((excluded >> i) & 1) continue;
        keys.push_back(control.veto_holders[i].classical);
        indexes.push_back(static_cast<uint8_t>(i));
    }
}

void AppendVetoLimb(CScript& script, const PoolControl& control, uint16_t excluded)
{
    std::vector<PoolMember> remaining;
    for (size_t i = 0; i < control.veto_holders.size(); ++i) {
        if (((excluded >> i) & 1) == 0) remaining.push_back(control.veto_holders[i]);
    }
    if (remaining.empty()) {
        script << OP_0;
        return;
    }
    // Option B: two holders. Never more than remain (a structure with B has
    // no removal, so all of them remain).
    AppendThreshold(script, static_cast<uint8_t>(std::min<size_t>(control.VetoSignatures(), remaining.size())), remaining, /*verify=*/false);
}

std::vector<unsigned char> EncodeRemovals(const std::vector<RemovalCertificate>& removals)
{
    std::vector<unsigned char> out{1, static_cast<unsigned char>(removals.size())};
    for (const RemovalCertificate& r : removals) {
        out.push_back(r.holder);
        PutU32(out, r.not_after_height);
        out.push_back(static_cast<unsigned char>(r.signatures.size()));
        for (const PoolAuthSignature& s : r.signatures) {
            out.push_back(s.signer.member);
            out.push_back(s.public_key.size() & 0xff);
            out.push_back((s.public_key.size() >> 8) & 0xff);
            out.insert(out.end(), s.public_key.begin(), s.public_key.end());
            PutU32(out, static_cast<uint32_t>(s.signature.size()));
            out.insert(out.end(), s.signature.begin(), s.signature.end());
        }
    }
    return out;
}

std::optional<std::vector<RemovalCertificate>> DecodeRemovals(std::span<const unsigned char> payload, const PoolControl& control)
{
    Reader r{payload};
    if (r.U8() != 1) return std::nullopt;
    const size_t count = r.U8();
    if (!r.ok || count == 0 || count > POOL_MAX_VETO_HOLDERS) return std::nullopt;
    std::vector<RemovalCertificate> out;
    for (size_t i = 0; i < count; ++i) {
        RemovalCertificate c;
        c.holder = r.U8();
        c.not_after_height = r.UN(4);
        const size_t n_sigs = r.U8();
        if (!r.ok || n_sigs == 0 || n_sigs > POOL_MAX_VETO_HOLDERS) return std::nullopt;
        if (i > 0 && c.holder <= out.back().holder) return std::nullopt; // ascending, no holder twice
        for (size_t k = 0; k < n_sigs; ++k) {
            PoolAuthSignature s;
            s.signer.group = POOL_ROLE_VETO;
            s.signer.member = r.U8();
            if (r.UN(2) != control.pq_entry.public_key_bytes) return std::nullopt;
            const auto pk = r.Bytes(control.pq_entry.public_key_bytes);
            if (r.UN(4) != control.pq_entry.signature_bytes) return std::nullopt;
            const auto sig = r.Bytes(control.pq_entry.signature_bytes);
            if (!r.ok) return std::nullopt;
            s.public_key.assign(pk.begin(), pk.end());
            s.signature.assign(sig.begin(), sig.end());
            if (k > 0 && s.signer.member <= c.signatures.back().signer.member) return std::nullopt; // no signer twice
            c.signatures.push_back(std::move(s));
        }
        out.push_back(std::move(c));
    }
    if (!r.ok || !r.s.empty()) return std::nullopt;
    return out;
}

uint256 ComputeRemovalMessage(const uint256& network_id, const uint256& activation_id,
                              const uint256& recovery_profile_hash, uint8_t holder,
                              const uint256& holder_pq_key_hash, uint32_t not_after_height)
{
    std::vector<unsigned char> pre;
    pre.insert(pre.end(), network_id.begin(), network_id.end());
    pre.insert(pre.end(), activation_id.begin(), activation_id.end());
    pre.insert(pre.end(), recovery_profile_hash.begin(), recovery_profile_hash.end());
    pre.push_back(holder);
    pre.insert(pre.end(), holder_pq_key_hash.begin(), holder_pq_key_hash.end());
    PutU32(pre, not_after_height);
    return PoolTaggedHash("PQRECOVERY/veto-holder-removal/v1", pre);
}

namespace {
//! Shared by both removal variants. `signers_barred` are holders whose
//! signature does not count; `removed_out` is the set these certificates name.
bool CheckRemovalCertificates(const PoolControl& control, const std::vector<RemovalCertificate>& removals,
                              uint16_t already_gone, int height, uint16_t& removed_out, size_t& signature_count, const char*& reason)
{
    signature_count = 0;
    removed_out = 0;
    const size_t V = control.veto_holders.size();
    uint16_t removed = 0;
    reason = "removal-unknown-holder";
    for (const RemovalCertificate& c : removals) {
        if (c.holder >= V) return false;
        if ((removed >> c.holder) & 1) return false; // one certificate for each holder
        removed |= static_cast<uint16_t>(1u << c.holder);
    }
    if (removals.empty()) return false;
    reason = "removal-already-recorded";
    if ((removed & already_gone) != 0) return false;
    reason = "removal-below-the-floor";
    size_t gone = removals.size();
    for (size_t i = 0; i < V; ++i) gone += (already_gone >> i) & 1;
    if (gone > V || V - gone < control.min_veto_holders) return false;
    const size_t majority_of_others = (V - 1) / 2 + 1; // more than half of the V - 1 others
    for (const RemovalCertificate& c : removals) {
        reason = "removal-expired";
        if (height < 0 || static_cast<uint64_t>(height) > c.not_after_height) return false;
        reason = "removal-below-a-majority-of-the-others";
        if (c.signatures.size() < majority_of_others) return false;
        for (const PoolAuthSignature& s : c.signatures) {
            reason = "removal-signer-invalid";
            if (s.signer.member >= V) return false;
            // Not the holder being removed, not a holder this record removes,
            // and not a holder already removed.
            if (((removed | already_gone) >> s.signer.member) & 1) return false;
        }
        signature_count += c.signatures.size();
    }
    removed_out = removed;
    reason = "";
    return true;
}
} // namespace

bool CheckRemovalsStructure(const PoolControl& control, const std::vector<RemovalCertificate>& removals,
                            uint16_t excluded, int height, size_t& signature_count, const char*& reason)
{
    signature_count = 0;
    reason = "removal-without-the-fix";
    if (!control.RemovalByCertificate()) return false;
    // The removed set is exactly what the release leaves out (checked first:
    // it is the rule that ties a certificate to the release presenting it).
    uint16_t named = 0;
    reason = "removal-unknown-holder";
    for (const RemovalCertificate& c : removals) {
        if (c.holder >= control.veto_holders.size()) return false;
        named |= static_cast<uint16_t>(1u << c.holder);
    }
    reason = "removal-set-is-not-the-excluded-set";
    if (named != excluded || removals.empty()) return false;
    uint16_t removed = 0;
    return CheckRemovalCertificates(control, removals, /*already_gone=*/0, height, removed, signature_count, reason);
}

bool CheckRecordedRemovalsStructure(const PoolControl& control, const std::vector<RemovalCertificate>& removals,
                                    uint16_t recorded, int height, size_t& signature_count, const char*& reason)
{
    signature_count = 0;
    reason = "removal-without-the-fix";
    if (!control.RemovalRecorded()) return false;
    uint16_t removed = 0;
    return CheckRemovalCertificates(control, removals, recorded, height, removed, signature_count, reason);
}

bool VerifyRemovals(const PoolControl& control, const std::vector<RemovalCertificate>& removals,
                    const uint256& network_id, const uint256& activation_id,
                    const uint256& recovery_profile_hash, const char*& reason)
{
    for (const RemovalCertificate& c : removals) {
        reason = "removal-unknown-holder";
        if (c.holder >= control.veto_holders.size()) return false;
        const uint256 message = ComputeRemovalMessage(network_id, activation_id, recovery_profile_hash, c.holder,
                                                      control.veto_holders[c.holder].pq_key_hash, c.not_after_height);
        uint256 authorization_message;
        reason = "pool-auth-message-layout";
        if (!registered::AuthorizationMessage(control.pq_entry, message, authorization_message)) return false;
        for (const PoolAuthSignature& s : c.signatures) {
            reason = "removal-signer-invalid";
            if (s.signer.member >= control.veto_holders.size()) return false;
            const auto hash = seedproof::qd4recon::ComputeAuthorityHash(control.pq_entry.authority_profile, s.public_key);
            reason = "pool-auth-key-not-in-profile";
            if (!std::equal(hash.begin(), hash.end(), control.veto_holders[s.signer.member].pq_key_hash.begin())) return false;
            reason = "removal-signature";
            if (!registered::VerifyFactorSignature(control.pq_entry, s.public_key, authorization_message, s.signature)) return false;
        }
    }
    reason = "";
    return true;
}

std::vector<std::vector<unsigned char>> BuildGovernanceWitnessPrefix(
    const PoolControl& control, size_t level,
    const std::vector<std::vector<std::vector<unsigned char>>>& signatures)
{
    std::vector<std::vector<unsigned char>> out;
    if (level >= control.levels.size()) return out;
    for (size_t k = signatures.size(); k-- > 0;) {
        out.emplace_back(); // the OP_CHECKMULTISIG dummy
        for (const auto& sig : signatures[k]) out.push_back(sig);
    }
    for (auto& sel : LevelSelectors(control, level)) out.push_back(std::move(sel));
    return out;
}

bool ReadGovernanceWitness(const PoolControl& control, size_t level,
                           const std::vector<std::vector<unsigned char>>& stack,
                           std::vector<std::vector<std::vector<unsigned char>>>& signatures)
{
    signatures.clear();
    if (level >= control.levels.size()) return false;
    const PoolLevel& l = control.levels[level];
    const std::vector<std::vector<unsigned char>> selectors = LevelSelectors(control, level);
    size_t expected = selectors.size();
    for (uint8_t g : l.groups) expected += size_t{control.groups[g].threshold} + 1;
    if (stack.size() != expected) return false;
    signatures.resize(l.groups.size());
    size_t pos = 0;
    for (size_t k = l.groups.size(); k-- > 0;) {
        const PoolGroup& g = control.groups[l.groups[k]];
        if (!stack[pos++].empty()) return false; // the dummy
        for (uint8_t i = 0; i < g.threshold; ++i) {
            const std::vector<unsigned char>& sig = stack[pos++];
            // SIGHASH_ALL, no ANYONECANPAY: the classical signatures bind the
            // whole transaction, the authorization record included.
            if (sig.empty() || sig.back() != SIGHASH_ALL) return false;
            signatures[k].push_back(sig);
        }
    }
    for (const auto& sel : selectors) {
        if (stack[pos++] != sel) return false;
    }
    return true;
}

std::vector<unsigned char> EncodePoolAuth(const PoolAuth& auth)
{
    std::vector<unsigned char> out{1, static_cast<unsigned char>(auth.purpose), static_cast<unsigned char>(auth.signatures.size())};
    for (const PoolAuthSignature& s : auth.signatures) {
        out.push_back(s.signer.group);
        out.push_back(s.signer.member);
        out.push_back(s.public_key.size() & 0xff);
        out.push_back((s.public_key.size() >> 8) & 0xff);
        out.insert(out.end(), s.public_key.begin(), s.public_key.end());
        PutU32(out, static_cast<uint32_t>(s.signature.size()));
        out.insert(out.end(), s.signature.begin(), s.signature.end());
    }
    return out;
}

std::optional<PoolAuth> DecodePoolAuth(std::span<const unsigned char> payload, const PoolControl& control)
{
    Reader r{payload};
    if (r.U8() != 1) return std::nullopt;
    PoolAuth auth;
    const uint8_t purpose = r.U8();
    if (purpose < static_cast<uint8_t>(PoolPurpose::RELEASE) || purpose > static_cast<uint8_t>(PoolPurpose::PROFILE_CHANGE)) return std::nullopt;
    auth.purpose = static_cast<PoolPurpose>(purpose);
    const size_t count = r.U8();
    if (!r.ok || count == 0) return std::nullopt;
    // The stated lengths are checked against the pinned parameter set before
    // any byte of a key or signature is read.
    if (payload.size() != PoolAuthBytes(control, count)) return std::nullopt;
    for (size_t i = 0; i < count; ++i) {
        PoolAuthSignature s;
        s.signer.group = r.U8();
        s.signer.member = r.U8();
        if (r.UN(2) != control.pq_entry.public_key_bytes) return std::nullopt;
        const auto pk = r.Bytes(control.pq_entry.public_key_bytes);
        if (r.UN(4) != control.pq_entry.signature_bytes) return std::nullopt;
        const auto sig = r.Bytes(control.pq_entry.signature_bytes);
        if (!r.ok) return std::nullopt;
        s.public_key.assign(pk.begin(), pk.end());
        s.signature.assign(sig.begin(), sig.end());
        if (i > 0 && !(auth.signatures.back().signer < s.signer)) return std::nullopt; // ascending, no holder twice
        auth.signatures.push_back(std::move(s));
    }
    if (!r.ok || !r.s.empty()) return std::nullopt;
    return auth;
}

bool IdentifyClassicalSigners(const CTransaction& tx, unsigned int input_index,
                              const std::vector<CTxOut>& spent_outputs,
                              const std::vector<unsigned char>& witness_script,
                              const std::vector<CPubKey>& keys,
                              const std::vector<std::vector<unsigned char>>& signatures,
                              std::vector<uint8_t>& positions)
{
    positions.clear();
    if (input_index >= tx.vin.size() || spent_outputs.size() != tx.vin.size()) return false;
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent_outputs}, /*force=*/true);
    const GenericTransactionSignatureChecker<CTransaction> checker(&tx, input_index, spent_outputs[input_index].nValue, txdata,
                                                                    MissingDataBehavior::FAIL);
    const CScript script_code(witness_script.begin(), witness_script.end());
    size_t isig = 0, ikey = 0;
    while (isig < signatures.size()) {
        if (signatures.size() - isig > keys.size() - ikey) return false;
        const std::vector<unsigned char> key(keys[ikey].begin(), keys[ikey].end());
        if (checker.CheckECDSASignature(signatures[isig], key, script_code, SigVersion::WITNESS_V0)) {
            positions.push_back(static_cast<uint8_t>(ikey));
            ++isig;
        }
        ++ikey;
    }
    return true;
}

uint256 SlhDsaPoolAuthVerifierId()
{
    return PoolTaggedHash("QSAVE/recovery/pool-auth-verifier/slh-dsa/v1", {});
}

const IPoolAuthVerifier* GetPoolAuthVerifier(const uint256& verifier_id)
{
    const auto& map = PoolVerifiers();
    const auto it = map.find(verifier_id);
    return it == map.end() ? nullptr : it->second;
}

uint256 ComputeVetoMessage(const uint256& network_id, const uint256& activation_id,
                           const uint256& recovery_profile_hash, PoolPurpose purpose,
                           uint8_t holder_index, const uint256& tx_digest)
{
    std::vector<unsigned char> pre;
    pre.insert(pre.end(), network_id.begin(), network_id.end());
    pre.insert(pre.end(), activation_id.begin(), activation_id.end());
    pre.insert(pre.end(), recovery_profile_hash.begin(), recovery_profile_hash.end());
    pre.push_back(static_cast<unsigned char>(purpose));
    pre.push_back(holder_index);
    pre.insert(pre.end(), tx_digest.begin(), tx_digest.end());
    return PoolTaggedHash("PQRECOVERY/veto/v1", pre);
}

} // namespace recovery
} // namespace QSAVE
