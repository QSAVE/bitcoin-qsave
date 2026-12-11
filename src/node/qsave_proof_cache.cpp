// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/qsave_proof_cache.h>

#include <hash.h>
#include <primitives/transaction.h>
#include <random.h>

namespace node {

QSAVEProofCache::QSAVEProofCache(size_t max_entries)
    : m_max_entries{max_entries}, m_salt{GetRandHash()} {}

uint256 QSAVEProofCache::Key(const uint256& consensus_domain, const CTransaction& spend, const CTransaction* proof_tx) const
{
    HashWriter h{TaggedHash("QSAVE/node/proof-cache/v1")};
    h << m_salt << consensus_domain << spend.GetWitnessHash().ToUint256();
    if (proof_tx != nullptr) {
        h << uint8_t{1} << proof_tx->GetWitnessHash().ToUint256();
    } else {
        h << uint8_t{0};
    }
    return h.GetSHA256();
}

bool QSAVEProofCache::Contains(const uint256& key) const
{
    LOCK(m_mutex);
    return m_valid.contains(key);
}

void QSAVEProofCache::Insert(const uint256& key)
{
    LOCK(m_mutex);
    if (m_max_entries == 0) return;
    if (!m_valid.insert(key).second) return;
    m_order.push_back(key);
    while (m_order.size() > m_max_entries) {
        m_valid.erase(m_order.front());
        m_order.pop_front();
    }
}

size_t QSAVEProofCache::Size() const
{
    LOCK(m_mutex);
    return m_valid.size();
}

void QSAVEProofCache::Clear()
{
    LOCK(m_mutex);
    m_valid.clear();
    m_order.clear();
}

QSAVEProofCache& GetQSAVEProofCache()
{
    // A seed-proof pair is about 275,000 weight units, so a mempool of 300 MB
    // holds a few thousand of them at most.
    static QSAVEProofCache cache{8192};
    return cache;
}

} // namespace node
