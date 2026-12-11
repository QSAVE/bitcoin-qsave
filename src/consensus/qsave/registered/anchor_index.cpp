// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/registered/anchor_index.h>

#include <algorithm>

namespace QSAVE::registered {

std::optional<Anchor> AnchorIndex::Get(const uint256& record_id) const
{
    const auto it = m_anchors.find(record_id);
    if (it != m_anchors.end()) return it->second;
    return m_store.ReadAnchor(record_id);
}

size_t AnchorIndex::ConnectBlock(const CBlock& block, int height, const Registry& registry)
{
    if (!registry.HeightWithinCutoff(height)) return 0;
    size_t added = 0;
    for (size_t t = 0; t < block.vtx.size(); ++t) {
        const CTransaction& tx = *block.vtx[t];
        for (size_t o = 0; o < tx.vout.size(); ++o) {
            std::span<const unsigned char> payload;
            RecordView view;
            if (!ExtractRecordPayload(tx.vout[o].scriptPubKey, payload)) continue;
            if (!CheckRecordStructure(payload, registry, view)) continue;
            const uint256 id = RecordId(payload);
            if (Get(id)) continue; // the earlier anchor stands
            m_anchors[id] = Anchor{height, static_cast<uint32_t>(t), static_cast<uint32_t>(o)};
            // No entry is made under the record's address tag. A record on
            // chain carries neither the script nor the source proof, so the
            // tag cannot be checked here, and anyone can mine a record that
            // carries the tag of another person's address. The tag is checked where
            // the record is used, against the spent script
            // (spend_verifier.cpp step 3).
            ++added;
        }
    }
    return added;
}

size_t AnchorIndex::DisconnectBlock(const CBlock& block, int height, const Registry& registry)
{
    if (!registry.HeightWithinCutoff(height)) return 0;
    size_t removed = 0;
    for (size_t t = 0; t < block.vtx.size(); ++t) {
        const CTransaction& tx = *block.vtx[t];
        for (size_t o = 0; o < tx.vout.size(); ++o) {
            std::span<const unsigned char> payload;
            RecordView view;
            if (!ExtractRecordPayload(tx.vout[o].scriptPubKey, payload)) continue;
            if (!CheckRecordStructure(payload, registry, view)) continue;
            const uint256 id = RecordId(payload);
            const std::optional<Anchor> a = Get(id);
            // Only the exact place that created the entry removes it.
            if (!a || *a != Anchor{height, static_cast<uint32_t>(t), static_cast<uint32_t>(o)}) continue;
            m_anchors[id] = std::nullopt;
            ++removed;
        }
    }
    return removed;
}

} // namespace QSAVE::registered
