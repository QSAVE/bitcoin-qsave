// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/registered/record.h>

#include <consensus/qsave/seedproof/qd4_reconstruct.h>

#include <algorithm>
#include <cstring>
#include <vector>

namespace QSAVE::registered {

namespace recon = QSAVE::seedproof::qd4recon;

uint256 RecordId(std::span<const unsigned char> record)
{
    const auto h = recon::TaggedHash("QD4/v1/record", record);
    uint256 out;
    std::memcpy(out.begin(), h.data(), 32);
    return out;
}

AddressTag ComputeAddressTag(uint8_t network_id, std::span<const unsigned char> script_pub_key)
{
    std::vector<unsigned char> pre;
    pre.reserve(1 + script_pub_key.size());
    pre.push_back(network_id);
    pre.insert(pre.end(), script_pub_key.begin(), script_pub_key.end());
    const auto h = recon::TaggedHash("QD4/v1/address-tag", pre);
    AddressTag tag;
    std::copy(h.begin(), h.begin() + ADDRESS_TAG_BYTES, tag.begin());
    return tag;
}

bool ExtractRecordPayload(const CScript& script, std::span<const unsigned char>& payload)
{
    const std::span<const unsigned char> s{script.data(), script.size()};
    // 68 bytes: OP_RETURN, the direct push opcode 0x44, the bytes.
    if (s.size() == 2 + RECORD_BYTES_PRIVATE && s[0] == OP_RETURN && s[1] == RECORD_BYTES_PRIVATE) {
        payload = s.subspan(2);
        return true;
    }
    // 80 bytes: OP_RETURN, OP_PUSHDATA1, the length byte, the bytes.
    if (s.size() == 3 + RECORD_BYTES_CHECKABLE && s[0] == OP_RETURN && s[1] == OP_PUSHDATA1 && s[2] == RECORD_BYTES_CHECKABLE) {
        payload = s.subspan(3);
        return true;
    }
    return false;
}

bool CheckRecordStructure(std::span<const unsigned char> record, const Registry& registry, RecordView& out)
{
    out = RecordView{};
    if (record.size() != RECORD_BYTES_PRIVATE && record.size() != RECORD_BYTES_CHECKABLE) return false;
    if (record[0] != 'Q' || record[1] != 'D' || record[2] != '4' || record[3] != 0x01) return false;
    RecordView v;
    v.format_id = record[4];
    v.network_id = record[5];
    v.authority_profile = record[6];
    v.source_profile_id = record[7];
    const bool checkable = v.format_id == 0x43;
    if (v.format_id != 0x41 && v.format_id != 0x42 && !checkable) return false;
    if (record.size() != (checkable ? RECORD_BYTES_CHECKABLE : RECORD_BYTES_PRIVATE)) return false;
    if (v.network_id != registry.network_id) return false;
    const RegistryEntry* entry = registry.Find(v.authority_profile);
    if (entry == nullptr) return false;
    if (!entry->AcceptsFormat(v.format_id) || !entry->AcceptsSourceProfile(v.source_profile_id)) return false;
    // checksum = TH("QD4/v1/checksum", record[0..64))[0..4)
    const auto c = recon::TaggedHash("QD4/v1/checksum", record.first(64));
    if (!std::equal(c.begin(), c.begin() + 4, record.begin() + 64)) return false;
    std::copy(record.begin(), record.begin() + 16, v.header_core.begin());
    std::memcpy(v.commitment_root.begin(), record.data() + 16, 32);
    if (checkable) {
        v.has_address_tag = true;
        std::copy(record.begin() + 68, record.begin() + 80, v.address_tag.begin());
    }
    out = v;
    return true;
}

} // namespace QSAVE::registered
