// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the consensus state of the recovery pool that is not in the UTXO
// set. PROVISIONAL: every rule that reads this is behind a switch of the pool's
// control structure (pool.h) that is off by default.
//
// What it holds, for each recovery profile (by its hash):
//   - the veto holders whose removal a block recorded, and the height
//     (captured-veto fix A, recorded variant);
//   - the value that left the pool at each height (the rate limit).
//
// It follows the registered route's anchor index (registered/anchor_index.h):
// the table lives in the chainstate database and is written in the same batch
// that moves the coins database from one tip to the next
// (CCoinsViewDB::BatchWrite), so it cannot disagree with the UTXO set after a
// crash, it works on a pruned node, and a reorganisation undoes it block by
// block. This class is the in-memory side: the changes of blocks connected or
// disconnected since the last write, layered over a reader of what is on disk.
// It is changed only after a block has been fully validated and applied, or
// fully disconnected.
//
// EVERY READ TAKES A HEIGHT and sees only what blocks BELOW that height
// recorded. A block is therefore checked against the state its parent left,
// whatever the table holds, and a block re-checked after later blocks were
// connected gives the same answer.

#ifndef BITCOIN_CONSENSUS_QSAVE_RECOVERY_POOL_STATE_H
#define BITCOIN_CONSENSUS_QSAVE_RECOVERY_POOL_STATE_H

#include <uint256.h>

#include <cstdint>
#include <map>
#include <optional>
#include <utility>
#include <vector>

namespace QSAVE {
namespace recovery {

using StateBytes = std::vector<unsigned char>;

//! What is on disk: an ordered table of byte keys.
class PoolStateStore
{
public:
    virtual ~PoolStateStore() = default;
    virtual std::optional<StateBytes> ReadPoolState(const StateBytes& key) const = 0;
    //! Every entry with from <= key < to, ascending by key (bytewise).
    virtual std::vector<std::pair<StateBytes, StateBytes>> ScanPoolState(const StateBytes& from, const StateBytes& to) const = 0;
};

//! What the pool transactions of ONE block do to the state, in the order of
//! the transactions in the block. Collected while the block is validated and
//! applied only once the whole block has connected.
struct PoolBlockEffects {
    struct Removal {
        uint256 profile_hash;
        uint8_t holder{0};
        uint8_t holders{0};     //!< V of the profile
        uint8_t min_holders{0}; //!< the floor of the profile
    };
    struct Released {
        uint256 profile_hash;
        int64_t amount{0};
    };
    std::vector<Removal> removals;
    std::vector<Released> released;
    bool Empty() const { return removals.empty() && released.empty(); }
};

class PoolState
{
public:
    explicit PoolState(const PoolStateStore& store) : m_store{store} {}

    //! The height at which the removal of `holder` was recorded, if a block
    //! below `height` recorded one.
    std::optional<int32_t> RemovalHeight(const uint256& profile_hash, uint8_t holder, int height) const;
    //! Bit i: holder i's removal was recorded by a block below `height`.
    uint16_t RemovalsRecorded(const uint256& profile_hash, int height) const;
    //! Bit i: holder i's removal is IN FORCE for a transaction mined at
    //! `height`: it was recorded at a height r with r + effect_delay < height.
    uint16_t RemovalsInForce(const uint256& profile_hash, uint32_t effect_delay, int height) const;
    //! The value that left the pool in the `window` blocks before `height`:
    //! heights height - window + 1 ... height - 1 (the block at `height`
    //! itself is the caller's to add). 0 for a window of 0 or 1.
    int64_t ReleasedInWindow(const uint256& profile_hash, uint32_t window, int height) const;

    //! Apply a block that has just been connected at `height`. A removal of a
    //! holder already recorded, or one that would leave fewer than the floor,
    //! changes nothing (two transactions of one block can each be valid alone
    //! and not together; the first in block order wins). Returns the number of
    //! entries written.
    size_t ConnectBlock(const PoolBlockEffects& effects, int height);
    //! Undo the block that has just been disconnected from `height`: erase
    //! every entry recorded at that height. Returns the number erased.
    size_t DisconnectBlock(int height);

    //! The pending changes, for the database writer. nullopt = erase.
    const std::map<StateBytes, std::optional<StateBytes>>& Pending() const { return m_pending; }
    //! Called by the database writer once the pending changes are in its batch.
    void ClearPending() { m_pending.clear(); }

    //! Generic access (pending first, then the store), for the typed readers
    //! above and for tests.
    std::optional<StateBytes> Get(const StateBytes& key) const;
    std::vector<std::pair<StateBytes, StateBytes>> Scan(const StateBytes& from, const StateBytes& to) const;

private:
    void Put(const StateBytes& key, const StateBytes& value) { m_pending[key] = value; }
    void Erase(const StateBytes& key) { m_pending[key] = std::nullopt; }

    const PoolStateStore& m_store;
    std::map<StateBytes, std::optional<StateBytes>> m_pending;
};

//! A store that holds nothing (a chainstate with no table, and tests).
class EmptyPoolStateStore final : public PoolStateStore
{
public:
    std::optional<StateBytes> ReadPoolState(const StateBytes&) const override { return std::nullopt; }
    std::vector<std::pair<StateBytes, StateBytes>> ScanPoolState(const StateBytes&, const StateBytes&) const override { return {}; }
};

} // namespace recovery
} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_RECOVERY_POOL_STATE_H
