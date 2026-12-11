// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE: the test double of the registered route's factor carrier interface
// (consensus/qsave/registered/factor_carrier.h). Test only: it is not part
// of the consensus header.

#ifndef BITCOIN_TEST_UTIL_QSAVE_FACTOR_CARRIER_DOUBLE_H
#define BITCOIN_TEST_UTIL_QSAVE_FACTOR_CARRIER_DOUBLE_H

#include <consensus/qsave/registered/factor_carrier.h>
#include <primitives/transaction.h>

#include <map>
#include <optional>
#include <utility>
#include <vector>

namespace QSAVE::registered {

//! TEST DOUBLE. Not a carrier: the bytes are held beside the transaction, keyed
//! by (txid, input index), and are not committed to by anything. It exists so
//! that the rule can be exercised before a carrier is fixed. Never
//! instantiated outside tests.
class TestDoubleFactorCarrier final : public FactorCarrier
{
public:
    void Set(const Txid& txid, unsigned int input_index, std::vector<unsigned char> bytes)
    {
        m_bytes[{txid, input_index}] = std::move(bytes);
    }
    std::optional<std::vector<unsigned char>> FactorBytes(const CTransaction& tx, unsigned int input_index) const override
    {
        const auto it = m_bytes.find({tx.GetHash(), input_index});
        if (it == m_bytes.end()) return std::nullopt;
        return it->second;
    }

private:
    std::map<std::pair<Txid, unsigned int>, std::vector<unsigned char>> m_bytes;
};

} // namespace QSAVE::registered

#endif // BITCOIN_TEST_UTIL_QSAVE_FACTOR_CARRIER_DOUBLE_H
