// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/recovery/template.h>

#include <consensus/qsave/recovery/pool.h>
#include <consensus/qsave/recovery/profile.h>
#include <crypto/sha256.h>

#include <algorithm>

namespace QSAVE {
namespace recovery {

namespace {

//! Extract one minimally-encoded data push of exactly `expected_len` bytes.
bool GetExactPush(const CScript& script, CScript::const_iterator& it,
                  size_t expected_len, std::vector<unsigned char>& out)
{
    opcodetype op;
    if (!script.GetOp(it, op, out)) return false;
    if (op > OP_PUSHDATA4) return false;
    return out.size() == expected_len;
}

bool GetExactOp(const CScript& script, CScript::const_iterator& it, opcodetype expected)
{
    opcodetype op;
    std::vector<unsigned char> data;
    if (!script.GetOp(it, op, data)) return false;
    return op == expected;
}

uint256 ToU256(const std::vector<unsigned char>& v)
{
    uint256 out;
    std::copy(v.begin(), v.end(), out.begin());
    return out;
}

} // namespace

std::vector<unsigned char> EncodeTemplateState(const RecoveryScriptMetadata& meta)
{
    std::vector<unsigned char> out;
    const TemplateState& st = meta.state;
    const auto u256 = [&out](const uint256& v) { out.insert(out.end(), v.begin(), v.end()); };
    switch (meta.kind) {
    case TemplateKind::RECOVERY:
        return out;
    case TemplateKind::RESERVE:
        out.push_back(static_cast<unsigned char>(TemplateKind::RESERVE));
        out.push_back(st.evidence_class);
        u256(st.claim_hash);
        return out;
    case TemplateKind::PENDING:
    case TemplateKind::VETOED: {
        if (st.destination_list) {
            out.push_back(meta.kind == TemplateKind::VETOED ? TEMPLATE_STATE_VETOED_LIST : TEMPLATE_STATE_PENDING_LIST);
        } else {
            out.push_back(static_cast<unsigned char>(meta.kind));
        }
        out.push_back(st.level);
        out.push_back(static_cast<unsigned char>(st.origin_kind));
        out.push_back(st.origin_evidence_class);
        u256(st.origin_claim_hash);
        u256(st.destination_hash);
        const auto amount = static_cast<uint64_t>(st.destination_amount);
        for (int i = 0; i < 8; ++i) out.push_back((amount >> (8 * i)) & 0xff);
        u256(st.claim_hash);
        out.push_back(st.excluded_veto & 0xff);
        out.push_back((st.excluded_veto >> 8) & 0xff);
        const auto reserve = static_cast<uint64_t>(st.reserve_amount);
        for (int i = 0; i < 8; ++i) out.push_back((reserve >> (8 * i)) & 0xff);
        out.push_back(st.reserve_class);
        if (meta.kind == TemplateKind::VETOED) {
            for (int i = 0; i < 4; ++i) out.push_back((st.pending_height >> (8 * i)) & 0xff);
            out.push_back(st.veto_holder);
        }
        return out;
    }
    }
    return out;
}

namespace {

//! Strict decode of a state push into `meta`. False for an unknown kind, a
//! wrong length, an origin that is not a held kind, or a non-zero unused field.
bool DecodeTemplateState(const std::vector<unsigned char>& blob, RecoveryScriptMetadata& meta)
{
    if (blob.empty()) return false;
    TemplateState st;
    size_t pos = 1;
    const auto u256 = [&blob, &pos]() { return ToU256(std::vector<unsigned char>(blob.begin() + pos - 32, blob.begin() + pos)); };
    // 04 and 05 are the PENDING and VETOED outputs of a release that pays a
    // destination list; the fields are those of 01 and 02.
    const bool list = blob[0] == TEMPLATE_STATE_PENDING_LIST || blob[0] == TEMPLATE_STATE_VETOED_LIST;
    const uint8_t kind_byte = blob[0] == TEMPLATE_STATE_PENDING_LIST ? static_cast<uint8_t>(TemplateKind::PENDING)
                            : blob[0] == TEMPLATE_STATE_VETOED_LIST ? static_cast<uint8_t>(TemplateKind::VETOED)
                            : blob[0];
    st.destination_list = list;
    switch (static_cast<TemplateKind>(kind_byte)) {
    case TemplateKind::RESERVE:
        if (blob.size() != TEMPLATE_STATE_BYTES_RESERVE) return false;
        meta.kind = TemplateKind::RESERVE;
        st.evidence_class = blob[pos++];
        pos += 32;
        st.claim_hash = u256();
        break;
    case TemplateKind::PENDING:
    case TemplateKind::VETOED: {
        const bool vetoed = kind_byte == static_cast<unsigned char>(TemplateKind::VETOED);
        if (blob.size() != (vetoed ? TEMPLATE_STATE_BYTES_VETOED : TEMPLATE_STATE_BYTES_PENDING)) return false;
        meta.kind = vetoed ? TemplateKind::VETOED : TemplateKind::PENDING;
        st.level = blob[pos++];
        const uint8_t origin = blob[pos++];
        if (origin != static_cast<uint8_t>(TemplateKind::RECOVERY) && origin != static_cast<uint8_t>(TemplateKind::RESERVE)) return false;
        st.origin_kind = static_cast<TemplateKind>(origin);
        st.origin_evidence_class = blob[pos++];
        pos += 32;
        st.origin_claim_hash = u256();
        if (st.origin_kind == TemplateKind::RECOVERY && (st.origin_evidence_class != 0 || !st.origin_claim_hash.IsNull())) return false;
        pos += 32;
        st.destination_hash = u256();
        uint64_t amount = 0;
        for (int i = 0; i < 8; ++i) amount |= static_cast<uint64_t>(blob[pos + i]) << (8 * i);
        pos += 8;
        st.destination_amount = static_cast<int64_t>(amount);
        pos += 32;
        st.claim_hash = u256();
        st.excluded_veto = static_cast<uint16_t>(blob[pos]) | (static_cast<uint16_t>(blob[pos + 1]) << 8);
        pos += 2;
        uint64_t reserve = 0;
        for (int i = 0; i < 8; ++i) reserve |= static_cast<uint64_t>(blob[pos + i]) << (8 * i);
        pos += 8;
        st.reserve_amount = static_cast<int64_t>(reserve);
        st.reserve_class = blob[pos++];
        if (vetoed) {
            for (int i = 0; i < 4; ++i) st.pending_height |= static_cast<uint32_t>(blob[pos + i]) << (8 * i);
            pos += 4;
            st.veto_holder = blob[pos++];
        }
        break;
    }
    default:
        return false; // RECOVERY has no state push; anything else is unknown
    }
    meta.state = st;
    return true;
}

} // namespace

RecoveryScriptMetadata OriginMetadata(const RecoveryScriptMetadata& pending)
{
    RecoveryScriptMetadata origin = pending;
    origin.kind = pending.state.origin_kind;
    origin.state = TemplateState{};
    if (origin.kind == TemplateKind::RESERVE) {
        origin.state.evidence_class = pending.state.origin_evidence_class;
        origin.state.claim_hash = pending.state.origin_claim_hash;
    }
    return origin;
}

RecoveryScriptMetadata PendingMetadata(const RecoveryScriptMetadata& held, uint8_t level,
                                       const uint256& destination_hash, int64_t destination_amount,
                                       const uint256& claim_hash, uint16_t excluded_veto,
                                       int64_t reserve_amount, uint8_t reserve_class,
                                       bool destination_list)
{
    RecoveryScriptMetadata pending = held;
    pending.kind = TemplateKind::PENDING;
    pending.state = TemplateState{};
    pending.state.level = level;
    pending.state.origin_kind = held.kind;
    if (held.kind == TemplateKind::RESERVE) {
        pending.state.origin_evidence_class = held.state.evidence_class;
        pending.state.origin_claim_hash = held.state.claim_hash;
    }
    pending.state.destination_hash = destination_hash;
    pending.state.destination_amount = destination_amount;
    pending.state.claim_hash = claim_hash;
    pending.state.excluded_veto = excluded_veto;
    pending.state.reserve_amount = reserve_amount;
    pending.state.reserve_class = reserve_class;
    pending.state.destination_list = destination_list;
    return pending;
}

RecoveryScriptMetadata ReserveMetadata(const RecoveryScriptMetadata& held, uint8_t evidence_class,
                                       const uint256& claim_hash)
{
    RecoveryScriptMetadata reserve = held;
    reserve.kind = TemplateKind::RESERVE;
    reserve.state = TemplateState{};
    reserve.state.evidence_class = evidence_class;
    reserve.state.claim_hash = claim_hash;
    return reserve;
}

CScript BuildRecoveryWitnessScript(const RecoveryScriptMetadata& meta,
                                   const QSAVERecoveryProfile& profile)
{
    const auto u256 = [](const uint256& v) {
        return std::vector<unsigned char>(v.begin(), v.end());
    };
    const std::vector<unsigned char> version_le{
        static_cast<unsigned char>(meta.record_version & 0xff),
        static_cast<unsigned char>((meta.record_version >> 8) & 0xff)};

    CScript script;
    script << version_le << u256(meta.network_id) << OP_2DROP;
    script << u256(meta.activation_id) << u256(meta.recovery_profile_id) << OP_2DROP;
    script << u256(meta.recovery_policy_id) << u256(meta.recovery_id) << OP_2DROP;
    script << u256(meta.source_set_hash);
    if (meta.kind == TemplateKind::RECOVERY) {
        script << OP_DROP;
    } else {
        script << EncodeTemplateState(meta) << OP_2DROP;
    }
    script << OP_IF;
    script << OP_1;
    script << OP_ELSE;
    if (meta.kind == TemplateKind::PENDING || meta.kind == TemplateKind::VETOED) {
        AppendVetoLimb(script, profile.control, meta.state.excluded_veto);
    } else {
        AppendGovernanceLimb(script, profile.control);
    }
    script << OP_ENDIF;
    return script;
}

CScript RecoveryScriptPubKey(const CScript& witness_script)
{
    uint256 hash;
    CSHA256()
        .Write(witness_script.data(), witness_script.size())
        .Finalize(hash.begin());
    CScript spk;
    spk << OP_0 << std::vector<unsigned char>(hash.begin(), hash.end());
    return spk;
}

std::optional<RecoveryScriptMetadata> ParseRecoveryWitnessScript(
    const std::vector<unsigned char>& script_bytes,
    const QSAVERecoveryProfile& profile)
{
    const CScript script(script_bytes.begin(), script_bytes.end());
    CScript::const_iterator it = script.begin();
    std::vector<unsigned char> data;
    RecoveryScriptMetadata meta;

    if (!GetExactPush(script, it, 2, data)) return std::nullopt;
    meta.record_version = static_cast<uint16_t>(data[0]) | (static_cast<uint16_t>(data[1]) << 8);
    // Only the current record version is a recovery template. (Version 1
    // scripts carried a route_commitment push and never byte-match the
    // rebuild below anyway; this makes the version rule explicit.)
    if (meta.record_version != RECOVERY_TEMPLATE_RECORD_VERSION) return std::nullopt;
    if (!GetExactPush(script, it, 32, data)) return std::nullopt;
    meta.network_id = ToU256(data);
    if (!GetExactOp(script, it, OP_2DROP)) return std::nullopt;

    if (!GetExactPush(script, it, 32, data)) return std::nullopt;
    meta.activation_id = ToU256(data);
    if (!GetExactPush(script, it, 32, data)) return std::nullopt;
    meta.recovery_profile_id = ToU256(data);
    if (!GetExactOp(script, it, OP_2DROP)) return std::nullopt;

    if (!GetExactPush(script, it, 32, data)) return std::nullopt;
    meta.recovery_policy_id = ToU256(data);
    if (!GetExactPush(script, it, 32, data)) return std::nullopt;
    meta.recovery_id = ToU256(data);
    if (!GetExactOp(script, it, OP_2DROP)) return std::nullopt;

    if (!GetExactPush(script, it, 32, data)) return std::nullopt;
    meta.source_set_hash = ToU256(data);
    // The kind: OP_DROP next means RECOVERY; a push next is the state of
    // another kind. No structural walk past that: rebuild-and-compare below
    // checks the drop, both limbs, and every key byte in one comparison.
    {
        opcodetype op;
        if (!script.GetOp(it, op, data)) return std::nullopt;
        if (op == OP_DROP) {
            meta.kind = TemplateKind::RECOVERY;
        } else if (op <= OP_PUSHDATA4) {
            if (!DecodeTemplateState(data, meta)) return std::nullopt;
        } else {
            return std::nullopt;
        }
    }

    const CScript rebuilt = BuildRecoveryWitnessScript(meta, profile);
    if (rebuilt.size() != script_bytes.size() ||
        !std::equal(rebuilt.begin(), rebuilt.end(), script_bytes.begin())) {
        return std::nullopt;
    }
    return meta;
}

} // namespace recovery
} // namespace QSAVE
