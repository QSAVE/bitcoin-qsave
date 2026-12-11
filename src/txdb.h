// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TXDB_H
#define BITCOIN_TXDB_H

#include <coins.h>
#include <consensus/qsave/recovery/pool_state.h>      // QSAVE: recovery pool state (PROVISIONAL; behind switches)
#include <consensus/qsave/registered/anchor_index.h> // QSAVE: registered-route anchor index
#include <dbwrapper.h>
#include <kernel/caches.h>
#include <kernel/cs_main.h>
#include <sync.h>
#include <util/fs.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

class COutPoint;
class uint256;

//! User-controlled performance and debug options.
struct CoinsViewOptions {
    //! Maximum database write batch size in bytes.
    size_t batch_write_bytes{DEFAULT_DB_CACHE_BATCH};
    //! If non-zero, randomly exit when the database is flushed with (1/ratio) probability.
    int simulate_crash_ratio{0};
};

/** CCoinsView backed by the coin database (chainstate/) */
class CCoinsViewDB final : public CCoinsView, public QSAVE::registered::AnchorStore, public QSAVE::recovery::PoolStateStore
{
protected:
    DBParams m_db_params;
    CoinsViewOptions m_options;
    std::unique_ptr<CDBWrapper> m_db;
    //! QSAVE: pending changes to the registered-route anchor index, layered over
    //! what is on disk. Written to disk by BatchWrite, in the batch that marks
    //! the start of the move to the new tip.
    QSAVE::registered::AnchorIndex m_qsave_anchors{*this};
    //! QSAVE: pending changes to the recovery pool state, the same way.
    QSAVE::recovery::PoolState m_qsave_pool_state{*this};
public:
    explicit CCoinsViewDB(DBParams db_params, CoinsViewOptions options);

    std::optional<Coin> GetCoin(const COutPoint& outpoint) const override;
    std::optional<Coin> PeekCoin(const COutPoint& outpoint) const override;
    bool HaveCoin(const COutPoint& outpoint) const override;
    uint256 GetBestBlock() const override;
    std::vector<uint256> GetHeadBlocks() const override;
    void BatchWrite(CoinsViewCacheCursor& cursor, const uint256& block_hash) override;
    std::unique_ptr<CCoinsViewCursor> Cursor() const override;

    //! QSAVE: the registered-route anchor index of this chainstate.
    QSAVE::registered::AnchorIndex& QsaveAnchors() { return m_qsave_anchors; }
    const QSAVE::registered::AnchorIndex& QsaveAnchors() const { return m_qsave_anchors; }
    //! QSAVE: the recovery pool state of this chainstate.
    QSAVE::recovery::PoolState& QsavePoolState() { return m_qsave_pool_state; }
    const QSAVE::recovery::PoolState& QsavePoolState() const { return m_qsave_pool_state; }
    //! QSAVE: PoolStateStore, reading the chainstate database only (no pending changes).
    std::optional<QSAVE::recovery::StateBytes> ReadPoolState(const QSAVE::recovery::StateBytes& key) const override;
    std::vector<std::pair<QSAVE::recovery::StateBytes, QSAVE::recovery::StateBytes>> ScanPoolState(const QSAVE::recovery::StateBytes& from, const QSAVE::recovery::StateBytes& to) const override;
    //! QSAVE: AnchorStore, reading the chainstate database only (no pending changes).
    std::optional<QSAVE::registered::Anchor> ReadAnchor(const uint256& record_id) const override;
    //! QSAVE: the marker saying which registry the table on disk was built for, if any.
    std::optional<QSAVE::registered::AnchorMarker> ReadQsaveAnchorMarker() const;
    //! QSAVE: replace the whole table on disk, in ONE database batch: erase
    //! every anchor and tag entry, write the pending entries of `rebuilt` (if
    //! given), and write `marker` (or erase the marker if nullopt). The pending
    //! changes of this view's own index are discarded. Must be called only when
    //! nothing is pending against the coins (at startup, after the chain tip is
    //! loaded), because the table written is the one for the tip on disk.
    //! Returns the number of entries erased.
    size_t QsaveReplaceTable(const std::optional<QSAVE::registered::AnchorMarker>& marker, const QSAVE::registered::AnchorIndex* rebuilt);
    //! QSAVE: the number of anchor entries on disk (walks the table).
    size_t QsaveCountAnchorsOnDisk() const;

    //! Whether an unsupported database format is used.
    bool NeedsUpgrade();
    size_t EstimateSize() const override;

    //! Dynamically alter the underlying leveldb cache size.
    void ResizeCache(size_t new_cache_size) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
};

#endif // BITCOIN_TXDB_H
