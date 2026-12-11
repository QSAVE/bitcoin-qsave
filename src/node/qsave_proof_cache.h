// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: a cache of Phase-B results that were VALID, so that a
// proof verified when its transaction entered the mempool is not verified
// again when the block that contains it connects (the same idea as the
// script execution cache).
//
// Only success is cached. A failed verification is never recorded, so the
// cache cannot make an invalid proof valid; the worst a full or evicted cache
// does is cause a second verification.
//
// The key is a salted hash of everything Phase B reads for a normal spend
// job:
//   - the profile (its consensus domain: network, activation, encoding,
//     carrier format, cost table; and the stage has no input into Phase B);
//   - the spend's wtxid: its inputs, outputs, scriptSig and witness. The
//     spent outputs Phase B uses are those of the spend's outpoints, which
//     the txid fixes;
//   - the wtxid of the transaction whose bytes hold the bundle: under the
//     paired carrier the proof transaction (its witness IS the bundle), under
//     the OP_RETURN carrier the spend itself.
// Jobs that read anything else are not cached: a registered-route job (it
// reads the anchor index and the height) and a recovery job (heights).

#ifndef BITCOIN_NODE_QSAVE_PROOF_CACHE_H
#define BITCOIN_NODE_QSAVE_PROOF_CACHE_H

#include <sync.h>
#include <uint256.h>

#include <cstddef>
#include <deque>
#include <set>

class CTransaction;

namespace node {

class QSAVEProofCache
{
public:
    explicit QSAVEProofCache(size_t max_entries);

    //! The key for a spend and (under the paired carrier) its proof transaction.
    uint256 Key(const uint256& consensus_domain, const CTransaction& spend, const CTransaction* proof_tx) const;

    bool Contains(const uint256& key) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Record a key whose verification SUCCEEDED. Evicts the oldest entry when full.
    void Insert(const uint256& key) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    size_t Size() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void Clear() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    const size_t m_max_entries;
    const uint256 m_salt; //!< drawn once per process: keys cannot be precomputed
    mutable Mutex m_mutex;
    std::set<uint256> m_valid GUARDED_BY(m_mutex);
    std::deque<uint256> m_order GUARDED_BY(m_mutex);
};

//! The process-wide cache.
QSAVEProofCache& GetQSAVEProofCache();

} // namespace node

#endif // BITCOIN_NODE_QSAVE_PROOF_CACHE_H
