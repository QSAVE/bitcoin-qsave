// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the anchor index of the registered route. A registration sits in an
// OP_RETURN output, which never enters the UTXO set and which a pruned node
// discards. The node therefore keeps its own table of every structurally
// valid record mined on the active chain before advance registration ends:
//
//     record_id -> (height, position of the transaction in the block, output index)
//
// There is no table from an address to its records. A checkable record
// (format 0x43) carries an address tag, and the tag cannot be checked when the
// record is mined (the record carries neither the script nor the source
// proof), so an entry under it would let anyone claim a tag for an address
// that is not theirs. The tag is checked where a record is used, against the
// spent script. The table lives in the chainstate database and is
// written in the same batch that moves the coins database from one tip to the
// next (see CCoinsViewDB::BatchWrite), so it works on a pruned node, needs no
// transaction index, and cannot disagree with the UTXO set after a crash.
//
// This class is the in-memory side: the changes made by blocks connected or
// disconnected since the last write, layered over a reader of what is on disk.
// It is changed only after a block has been fully validated and applied (or
// fully disconnected), so a block that fails validation leaves no trace.

#ifndef BITCOIN_CONSENSUS_QSAVE_REGISTERED_ANCHOR_INDEX_H
#define BITCOIN_CONSENSUS_QSAVE_REGISTERED_ANCHOR_INDEX_H

#include <consensus/qsave/registered/record.h>
#include <consensus/qsave/registered/registry.h>
#include <primitives/block.h>
#include <uint256.h>

#include <cstdint>
#include <map>
#include <optional>
#include <utility>
#include <vector>

namespace QSAVE::registered {

//! Where a record was first mined.
struct Anchor {
    int32_t height{0};
    uint32_t tx_position{0};
    uint32_t output_index{0};

    friend bool operator==(const Anchor&, const Anchor&) = default;

    template <typename Stream>
    void Serialize(Stream& s) const { s << height << tx_position << output_index; }
    template <typename Stream>
    void Unserialize(Stream& s) { s >> height >> tx_position >> output_index; }
};

//! What the table on disk was built for. The table is complete for the active
//! chain, from `from_height` to the chainstate tip, under the registry with
//! this hash. `from_height` is 0 for a table that covers the chain from its
//! start (the only kind this build writes). A node whose registry in force has
//! another hash, or that finds no marker, must rebuild the table from blocks
//! before it connects anything (Chainstate::SyncQsaveAnchorIndex).
struct AnchorMarker {
    uint256 registry_hash;
    int32_t from_height{0};

    friend bool operator==(const AnchorMarker&, const AnchorMarker&) = default;

    template <typename Stream>
    void Serialize(Stream& s) const { s << registry_hash << from_height; }
    template <typename Stream>
    void Unserialize(Stream& s) { s >> registry_hash >> from_height; }
};

//! What is on disk.
class AnchorStore
{
public:
    virtual ~AnchorStore() = default;
    virtual std::optional<Anchor> ReadAnchor(const uint256& record_id) const = 0;
};

class AnchorIndex
{
public:
    explicit AnchorIndex(const AnchorStore& store) : m_store{store} {}

    //! The anchor of a record, from the pending changes first and then the store.
    std::optional<Anchor> Get(const uint256& record_id) const;

    //! Apply a block that has just been connected at `height`. Scans every
    //! output; indexes each structurally valid record that is not yet indexed,
    //! provided Registry::HeightWithinCutoff(height) holds. A record already
    //! indexed keeps its earlier anchor. Returns the number of records added.
    size_t ConnectBlock(const CBlock& block, int height, const Registry& registry);

    //! Undo a block that has just been disconnected from `height`. Re-scans the
    //! block and removes each record whose anchor is at that height (a record
    //! that was already indexed from an earlier block is left alone). Returns
    //! the number of records removed.
    size_t DisconnectBlock(const CBlock& block, int height, const Registry& registry);

    //! The pending changes, for the database writer. nullopt = erase.
    const std::map<uint256, std::optional<Anchor>>& PendingAnchors() const { return m_anchors; }
    //! Called by the database writer once the pending changes are in its batch.
    void ClearPending() { m_anchors.clear(); }

private:
    const AnchorStore& m_store;
    std::map<uint256, std::optional<Anchor>> m_anchors;
};

} // namespace QSAVE::registered

#endif // BITCOIN_CONSENSUS_QSAVE_REGISTERED_ANCHOR_INDEX_H
